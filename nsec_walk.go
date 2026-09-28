package main

import (
	"context"
	"database/sql"
	"fmt"
	"iter"
	"log"
	"math/big"
	"math/rand"
	"slices"
	"strings"
	"sync"

	"github.com/monoidic/dns"
	"github.com/monoidic/rangeset"
	"golang.org/x/sync/semaphore"
)

type walkZone struct {
	zone        dns.Name
	id          int64
	rrTypeChan  chan signedPairs
	sem         *semaphore.Weighted
	wg          *sync.WaitGroup
	pool        *sync.Pool
	mux         *sync.Mutex
	seenCounter map[rangeset.RangeEntry[dns.Name]]int
}

func (wz *walkZone) addKnown(rrT *dns.NSEC, rs *rangeset.RangeSet[dns.Name]) bool {
	rn := rangeset.RangeEntry[dns.Name]{Start: rrT.Hdr.Name, End: rrT.NextDomain}
	if !dns.IsSubDomain(wz.zone, rn.Start) {
		return false
	}

	if rs.ContainsRange(rn) {
		return false
	}

	rs.Add(rn)

	return true
}

func (wz *walkZone) unknownRanges(rs *rangeset.RangeSet[dns.Name]) iter.Seq[rangeset.RangeEntry[dns.Name]] {
	return func(yield func(rangeset.RangeEntry[dns.Name]) bool) {
		zone := wz.zone

		l := rs.Len()

		if l == 0 {
			// no known results, just give the whole zone
			_ = yield(rangeset.RangeEntry[dns.Name]{Start: zone, End: zone})
			return
		}

		firstRn := check1(rs.Get(0))
		firstName := firstRn.Start
		if firstName != zone {
			// unknown range before first known range
			if !yield(rangeset.RangeEntry[dns.Name]{Start: zone, End: firstName}) {
				return
			}
		}

		last := firstRn.End
		vi := firstRn
		for i := range l - 1 {
			vii := check1(rs.Get(i + 1))
			start := vi.End
			end := vii.Start
			last = vii.End

			if !yield(rangeset.RangeEntry[dns.Name]{Start: start, End: end}) {
				return
			}
			vi = vii
		}

		if last != zone {
			if !yield(rangeset.RangeEntry[dns.Name]{Start: last, End: zone}) {
				return
			}
		}
	}
}

func nsecWalkWorker(zoneChan <-chan retryWrap[nameData, empty], refeedChan chan<- retryWrap[nameData, empty], dataOutChan chan<- *walkZone, retryWg *sync.WaitGroup) {
	resolverWorker(zoneChan, refeedChan, dataOutChan, &dns.Msg{}, nsecWalkResolve, retryWg)
}

func nsecWalkResolveWorker(wz *walkZone, thisRn rangeset.RangeEntry[dns.Name]) {
	zone := wz.zone

	if !dns.IsSubDomain(zone, thisRn.Start) || !dns.IsSubDomain(zone, thisRn.End) {
		log.Printf("almost walked out of zone, range start %s, end %s", thisRn.Start, thisRn.End)
		return
	}

	knownRanges := rangeset.NewRangeset(dns.Compare, zone, true)

	full := rangeset.RangeEntry[dns.Name]{Start: zone, End: zone}
	for _, rn := range []rangeset.RangeEntry[dns.Name]{{Start: zone, End: thisRn.Start}, {Start: thisRn.End, End: zone}} {
		if rn != full {
			knownRanges.Add(rn)
		}
	}

	unknowns := slices.Collect(wz.unknownRanges(knownRanges))
	subdomains := make(Set[dns.Name])

	for _, rn := range unknowns {
		for middle := range getMiddle(zone, rn) {
			check(wz.sem.Acquire(context.Background(), 1))
			connCache := wz.pool.Get().(*connCache)
			msg := nsecWalkerResolve(middle, connCache)
			wz.pool.Put(connCache)
			wz.sem.Release(1)

			if msg == nil {
				continue
			}

			categorized := sortMsg(msg, wz.zone)
			wz.rrTypeChan <- categorized

			if subdomain, ok := categorized.descendedIntoSubdomain(zone); ok {
				subdomains.Add(subdomain)
				subrn, ok := genSubdomainRange(subdomain)
				if !ok {
					continue
				}
				knownRanges.Add(subrn)
				break
			}

			var foundSubdomains bool

			for _, pair := range categorized.signed {
				rrsigZone := pair.sig.SignerName
				if zone != rrsigZone && dns.IsSubDomain(zone, rrsigZone) {
					foundSubdomains = true
					subdomains.Add(rrsigZone)
				}

				switch pair.sig.TypeCovered {
				case dns.TypeSOA:
					for _, rr := range pair.rrset {
						soa := rr.(*dns.SOA)
						if soaZone := soa.Hdr.Name; dns.Compare(zone, soaZone) != 0 && dns.IsSubDomain(zone, soaZone) {
							foundSubdomains = true
							subdomains.Add(soaZone)
						}
					}
				}
			}

			longestCommon := longestCommonName(rn.Start, rn.End)
			if longestCommon != wz.zone && dns.IsSubDomain(wz.zone, longestCommon) {
			optLoop:
				for _, rr := range msg.Extra {
					opt, ok := rr.(*dns.OPT)
					if !ok {
						continue
					}

					for _, option := range opt.Option {
						ede, ok := option.(*dns.EDNS0_EDE)
						if !ok {
							continue
						}

						log.Printf("%s, range %s, name %s\n", ede, rn, middle)

						switch ede.InfoCode {
						case dns.ExtendedErrorCodeNotAuthoritative, dns.ExtendedErrorCodeNoReachableAuthority:
							log.Printf("got EDE no reachable authority, range %s, name %s\n", rn, middle)
							subdomains.Add(longestCommon)
							foundSubdomains = true
							break optLoop
						}
					}
				}
			}

			if foundSubdomains {
				continue
			}

			var expanded bool

			for _, pair := range categorized.signed {
				if pair.sig.TypeCovered != dns.TypeNSEC || pair.sig.SignerName != wz.zone {
					continue
				}
				for _, rr := range pair.rrset {
					rrT := rr.(*dns.NSEC)
					if wz.addKnown(rrT, knownRanges) {
						expanded = true
					}
				}
			}

			if expanded {
				// no need to get more from this range
				break
			}
		}
	}

	var thisDuped bool

	unknowns = slices.Collect(wz.unknownRanges(knownRanges))

	if len(unknowns) == 1 {
		unk := unknowns[0]
		for subdomain := range subdomains {
			subRange, ok := genSubdomainRange(subdomain)
			if ok && dns.Compare(subRange.Start, unk.Start) <= 0 && dns.Compare(subRange.End, unk.End) >= 0 {
				log.Printf("skipping subrange %s (covers %s)", subRange, unk)
				unknowns = nil
				break
			}
		}
	}

unkRanges:
	for _, rn := range unknowns {
		if rn == thisRn {
			thisDuped = true
			for subdomain := range subdomains {
				if dns.IsSubDomain(subdomain, rn.Start) && dns.IsSubDomain(subdomain, rn.End) {
					log.Printf("skip walking subdomain range %s for zone %s", rn, subdomain)
					continue unkRanges
				}
			}
			if !nsecForever {
				wz.mux.Lock()
				wz.seenCounter[thisRn]++
				doSkip := wz.seenCounter[thisRn] >= retries
				if doSkip {
					delete(wz.seenCounter, thisRn)
					wz.mux.Unlock()
					fmt.Printf("skipped range: %s\n", rn)
					continue
				}
				wz.mux.Unlock()
			}
			log.Printf("redoing range %s", rn)
		}
		wz.wg.Go(func() { nsecWalkResolveWorker(wz, rn) })
	}

	if !thisDuped && !nsecForever {
		wz.mux.Lock()
		delete(wz.seenCounter, thisRn)
		wz.mux.Unlock()
	}
}

// assumes canonical input
func longestCommonName(name1, name2 dns.Name) dns.Name {
	labels1 := name1.SplitRaw()
	labels2 := name2.SplitRaw()

	labelLen := min(len(labels1), len(labels2))

	for i := range labelLen {
		label1 := labels1[len(labels1)-1-i]
		label2 := labels2[len(labels2)-1-i]
		if label1 == label2 {
			continue
		}
		if i == 0 {
			return check1(dns.NameFromString("."))
		}
		return check1(dns.NameFromLabels(labels1[len(labels1)-i:]))
	}

	// all checked matched

	return check1(dns.NameFromLabels(labels1[len(labels1)-labelLen:]))
}

type signedRRs struct {
	sig   *dns.RRSIG
	rrset []dns.RR
}

type signKey struct {
	name   dns.Name
	rrType dns.Type
}

type signedPairs struct {
	signed   []signedRRs
	unsigned []dns.RR
}

func (sp *signedPairs) descendedIntoSubdomain(zone dns.Name) (ret dns.Name, ok bool) {
	// TODO entirely empty message, e.g from linhui.de5.net.
	for _, pair := range sp.signed {
		if pair.sig.SignerName == zone {
			return
		}
	}

	// no signed matches
	for _, rr := range sp.unsigned {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Name != zone {
			return soa.Hdr.Name, true
		}
	}

	// no other SOA
	return
}

func sortMsg(msg *dns.Msg, zone dns.Name) (ret signedPairs) {
	// kind of assumes the message is "normal"
	// at least enough to pass DNSSEC validation from a decent recursive resolver

	signSigs := make(map[signKey]*dns.RRSIG)
	signRRs := make(map[signKey][]dns.RR)

	for _, list := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range list {
			dns.Canonicalize(rr)
			switch rrT := rr.(type) {
			case *dns.RRSIG:
				if rrT.SignerName != zone {
					continue
				}
				key := signKey{name: rrT.Hdr.Name, rrType: rrT.TypeCovered}
				signSigs[key] = rrT
			default:
				hdr := rr.Header()
				key := signKey{name: hdr.Name, rrType: hdr.Rrtype}
				signRRs[key] = append(signRRs[key], rr)
			}
		}

		for k, sig := range signSigs {
			rrset, ok := signRRs[k]
			if !ok {
				continue
			}
			delete(signRRs, k)
			entry := signedRRs{
				sig:   sig,
				rrset: rrset,
			}
			ret.signed = append(ret.signed, entry)
		}

		for _, rrs := range signRRs {
			ret.unsigned = append(ret.unsigned, rrs...)
		}

		clear(signSigs)
		clear(signRRs)
	}

	return
}

func genSubdomainRange(subdomain dns.Name) (rangeset.RangeEntry[dns.Name], bool) {
	for _, nc := range []*nameConverter{ncAscii, ncSymbols, ncFull} {
		end, err := nc.getZoneEndNum(subdomain)
		if err != nil {
			continue
		}
		end.Add(end, big1)
		endName, err := nc.numToName(end)
		if err != nil {
			continue
		}

		ret := rangeset.RangeEntry[dns.Name]{Start: subdomain, End: endName}
		return ret, true
	}

	return rangeset.RangeEntry[dns.Name]{}, false
}

func nsecWalkResolve(_ *connCache, _ *dns.Msg, zd *retryWrap[nameData, empty]) (*walkZone, error) {
	wz := &walkZone{
		zone:        zd.val.name,
		id:          zd.val.id,
		rrTypeChan:  make(chan signedPairs, MIDBUFLEN),
		sem:         semaphore.NewWeighted(1000),
		wg:          &sync.WaitGroup{},
		pool:        &sync.Pool{},
		seenCounter: make(map[rangeset.RangeEntry[dns.Name]]int),
		mux:         &sync.Mutex{},
	}

	zone := zd.val.name

	wz.pool.New = func() any { return getConnCache() }
	wz.wg.Go(func() { nsecWalkResolveWorker(wz, rangeset.RangeEntry[dns.Name]{Start: zone, End: zone}) })

	go func() {
		wz.wg.Wait()
		close(wz.rrTypeChan)
	}()

	return wz, nil
}

func nsecWalkerResolve(name dns.Name, connCache *connCache) *dns.Msg {
	msg := dns.Msg{
		MsgHdr: dns.MsgHdr{
			Opcode:           dns.OpcodeQuery,
			RecursionDesired: true,
			Rcode:            dns.RcodeSuccess,
		},
		Question: []dns.Question{{
			Qclass: dns.ClassINET,
			Qtype:  dns.TypeCNAME,
			Name:   name,
		}},
	}

	msgSetSize(&msg)
	msg.Extra[0].(*dns.OPT).SetDo()

	res, err := plainResolveRandom(&msg, connCache)
	if err == nil {
		return res
	}

	return nil
}

func nsecWalkMaster(db *sql.DB, seq iter.Seq[nameData]) {
	tablesFields := map[string]string{
		"name":    "name",
		"rr_type": "name",
		"rr_name": "name",
	}
	namesStmts := map[string]string{
		"walk_res":     "INSERT OR IGNORE INTO zone_walk_res (zone_id, rr_name_id, rr_type_id) VALUES (?, ?, ?)",
		"subdomain":    "UPDATE name SET parent_id=? WHERE id=?",
		"set_walked":   "UPDATE name SET nsec_walked=TRUE WHERE id=?",
		"name_to_zone": "UPDATE name SET is_zone=TRUE WHERE id=?",
	}

	netWriter(db, seq, tablesFields, namesStmts, nsecWalkWorker, nsecWalkInsert)
}

func nsecWalkResults(db *sql.DB) {
	readerWriter("fetching zone walk results", db, getUnqueriedNsecRes(db), nsecWalkResWriter)
}

func nsecWalkResWriter(db *sql.DB, seq iter.Seq[rrDBData]) {
	tablesFields := map[string]string{
		"name":     "name",
		"rr_type":  "name",
		"rr_name":  "name",
		"rr_value": "value",
	}
	namesStmts := map[string]string{
		"insert":  "INSERT OR IGNORE INTO zone2rr (zone_id, rr_type_id, rr_name_id, rr_value_id, from_self) VALUES (?, ?, ?, ?, TRUE)",
		"queried": "UPDATE zone_walk_res SET queried=TRUE WHERE id=?",
	}

	netWriter(db, seq, tablesFields, namesStmts, nsecWalkResultResolver, nsecWalkResWrite)
}

func nsecWalkResWrite(tsm *TableStmtMap, res nsecWalkResolveRes) {
	var rrTypeID, rrNameID int64
	defaultRRTypeID := res.rrType.id
	defaultRRNameID := res.rrName.id

	for _, rr := range res.results {
		if rr.rrType == res.rrType.name {
			rrTypeID = defaultRRTypeID
		} else {
			rrTypeID = tsm.get("rr_type", rr.rrType)
		}

		if rr.rrName == res.rrName.name {
			rrNameID = defaultRRNameID
		} else {
			rrNameID = tsm.get("rr_name", rr.rrName.String())
		}

		rrValueID := tsm.get("rr_value", rr.rrValue)
		zoneID := res.rrValue.id

		tsm.exec("insert", zoneID, rrTypeID, rrNameID, rrValueID)
	}

	tsm.exec("queried", res.id)
}

func nsecWalkInsert(tsm *TableStmtMap, wz *walkZone) {
	zoneID := wz.id

	addSubdomain := func(subdomain dns.Name) {
		if wz.zone == subdomain || !dns.IsSubDomain(wz.zone, subdomain) {
			return
		}

		childZoneID := tsm.get("name", subdomain.String())
		tsm.exec("name_to_zone", childZoneID)
		tsm.exec("subdomain", zoneID, childZoneID)
	}

	for pairs := range wz.rrTypeChan {
		for _, pair := range pairs.signed {
			name := getSigName(pair.sig)
			addSubdomain(name)
			rrNameID := tsm.get("rr_name", name.String())

			switch pair.sig.TypeCovered {
			case dns.TypeSOA:
				for _, rr := range pair.rrset {
					soa := rr.(*dns.SOA)
					addSubdomain(soa.Hdr.Name)
				}

			case dns.TypeNSEC:
				for _, rr := range pair.rrset {
					nsec := rr.(*dns.NSEC)

				rrtLoop:
					for rrType := range nsec.TypeBitMap.Iter {
						switch rrType {
						case dns.TypeNSEC, dns.TypeRRSIG, dns.TypeNXNAME:
							// skip
							continue rrtLoop
						}

						rrTypeID := tsm.get("rr_type", rrType.String())

						tsm.exec("walk_res", zoneID, rrNameID, rrTypeID)
					}
				}
			}
		}
	}

	tsm.exec("set_walked", zoneID)
}

func nsecWalk(db *sql.DB) {
	readerWriter("performing NSEC walks", db, getDbNameData(`
	SELECT DISTINCT zone.name, zone.id
	FROM name AS zone
	INNER JOIN zone_nsec_state ON zone_nsec_state.zone_id = zone.id
	INNER JOIN nsec_state ON zone_nsec_state.nsec_state_id = nsec_state.id
	WHERE nsec_state.name='plain_nsec'
	AND zone.nsec_walked=FALSE
	AND zone.inserted=FALSE
	AND zone.is_zone=TRUE AND zone.registered=TRUE AND zone.valid=TRUE
`, db), nsecWalkMaster)
}

var rootName = mustParseName(".")

func _getMiddle(zone dns.Name, rn rangeset.RangeEntry[dns.Name]) iter.Seq[dns.Name] {
	start := rn.Start
	end := rn.End
	return func(yield func(dns.Name) bool) {
		splitStart := start.SplitRaw()
		splitEnd := end.SplitRaw()

		if end != zone && end != rootName && splitEnd == nil {
			log.Panicf("end splits to nil: %s", end)
		}

		if start != zone && start != rootName && splitStart == nil {
			log.Panicf("start splits to nil: %s", start)
		}

		splitStartCopy := slices.Clone(splitStart)
		splitEndCopy := slices.Clone(splitEnd)
		slices.Reverse(splitStartCopy)
		slices.Reverse(splitEndCopy)

		var commonLabels int
		for i := range min(len(splitStartCopy), len(splitEndCopy)) {
			if splitStartCopy[i] != splitEndCopy[i] {
				break
			}
			commonLabels++
		}

		common := splitStartCopy[:commonLabels]
		slices.Reverse(common)

		if len(splitEnd) > 0 && len(strings.Trim(splitEnd[0], labelChars)) > 0 {
			// random crap that should work for the range ["example.com."", "*.example.com."]
			// shouldn't run into this very often anyway
			if splitEnd[0] == "*" {
				for _, s := range []string{" ", "!", "$"} {
					if res, err := dns.NameFromLabels(append([]string{s}, common...)); err == nil && !yield(res) {
						return
					}
				}
			}

			if !yield(start) {
				return
			}
			if res, err := dns.NameFromLabels(append([]string{"-"}, splitStart...)); err == nil && !yield(res) {
				return
			}
		}

		if len(splitEnd) > 0 {
			last := splitEnd[0]
			if last[len(last)-1] == '-' {
				last = last[:len(last)-1] + ","
				if res, err := dns.NameFromLabels(append([]string{last}, common...)); err == nil && !yield(res) {
					return
				}
			}
		}

		startNum := &big.Int{}
		endNum := &big.Int{}
		diff := &big.Int{}
		rnd := rand.New(rand.NewSource(rand.Int63()))
		var err error

		for _, lc := range []*labelConverter{lcAscii, lcSymbols, lcFull} {
			startNum.Set(big0)
			endNum.Set(lc.maxLabelNum)
			var startLen, endLen int

			if commonLabels < len(splitStartCopy) {
				startNumX, err := lc.labelToNum(splitStartCopy[commonLabels])
				if err != nil {
					continue
				}
				startNum.Set(startNumX)
				startLen = len(splitStartCopy[commonLabels])
			}
			if commonLabels < len(splitEndCopy) {
				endNumX, err := lc.labelToNum(splitEndCopy[commonLabels])
				if err != nil {
					continue
				}
				endNum.Set(endNumX)
				endLen = len(splitEndCopy[commonLabels])
			}

			if startNum.Cmp(endNum) != -1 {
				// startNum >= endNum
				startNum.SetInt64(0)
				endNum.Set(lc.maxLabelNum)
			}

			commonLen := check1(dns.NameFromLabels(common)).EncodedLen()

			// try to be at least a bit longer than the start/end of the range
			splitALen := 2 + max(startLen, endLen)
			// try to be at least 10 characters regardless
			splitALen = max(splitALen, 10)
			// clamp according to protocol-defined max label/name limits
			splitALen = min(splitALen, MAX_NAME_LEN-commonLen-2, MAX_LABEL_LEN)
			for splitS := range lc.bisectLabel(startNum, endNum, splitALen) {
				res, err := dns.NameFromLabels(append([]string{splitS}, common...))
				if err != nil {
					continue
				}
				if !yield(res) {
					return
				}
			}

			if len(splitStartCopy) >= len(splitEndCopy) {
				continue
			}
			if !dns.IsSubDomain(start, end) {
				continue
			}

			startNum.Set(big0)
			endNumX, err := lc.labelToNum(splitEndCopy[commonLabels])
			if err != nil {
				continue
			}
			endNum.Set(endNumX)

			for splitS := range lc.bisectLabel(startNum, endNum, 20) {
				if res, err := dns.NameFromLabels(append([]string{splitS}, common...)); err == nil && !yield(res) {
					return
				}
			}
		}

		for _, nc := range []*nameConverter{ncAscii, ncSymbols, ncFull} {
			startNum, err = nc.nameToNum(rn.Start)
			if err != nil {
				continue
			}

			if rn.End == zone {
				endNum, err = nc.getZoneEndNum(rn.End)
			} else {
				endNum, err = nc.nameToNum(rn.End)
			}

			if err != nil {
				continue
			}

			diff.Sub(endNum, startNum)

			diff.Rand(rnd, diff)
			diff.Add(diff, startNum)
			midName, err := nc.numToName(diff)
			if err != nil {
				continue
			}

			if !yield(midName) {
				return
			}
		}
	}
}

func getMiddle(zone dns.Name, rn rangeset.RangeEntry[dns.Name]) iter.Seq[dns.Name] {
	return func(yield func(dns.Name) bool) {
		for res := range _getMiddle(zone, rn) {
			if !dns.IsSubDomain(zone, res) {
				continue
			}
			if dns.Compare(rn.Start, res) == 1 {
				continue
			}
			if rn.End != zone && dns.Compare(res, rn.End) != -1 {
				continue
			}
			if !yield(res) {
				return
			}
		}
	}
}

func getSigName(sig *dns.RRSIG) dns.Name {
	if sig.Hdr.Name.CountLabel() == int(sig.Labels) {
		return sig.Hdr.Name
	}

	// wildcard
	split := sig.Hdr.Name.SplitRaw()
	split = split[len(split)-int(sig.Labels):]
	split = append([]string{"*"}, split...)
	return check1(dns.NameFromLabels(split))
}
