package main

import (
	"context"
	"database/sql"
	"iter"
	"log"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/monoidic/dns"
	"golang.org/x/sync/semaphore"
)

type e164Entry struct {
	name     string
	wildcard int
}
type e164WalkZone struct {
	numChan chan e164Entry
	sem     *semaphore.Weighted
	wg      *sync.WaitGroup
	pool    *sync.Pool
}

func walkE164(db *sql.DB) {
	readerWriter("performing e164 walks", db, getDbNameData(`
	SELECT DISTINCT zone.name, zone.id
	FROM name AS zone
	WHERE zone.name LIKE '%.e164.arpa.'
`, db), walkE164Master)
}

func walkE164Master(db *sql.DB, seq iter.Seq[nameData]) {
	namesStmts := map[string]string{
		"add_num": "INSERT OR IGNORE INTO e164_number (num, wildcard) VALUES (?, ?)",
	}

	netWriter(db, seq, nil, namesStmts, walkE164Worker, walkE164Insert)
}

func walkE164Worker(zoneChan <-chan retryWrap[nameData, empty], refeedChan chan<- retryWrap[nameData, empty], dataOutChan chan<- *e164WalkZone, retryWg *sync.WaitGroup) {
	resolverWorker(zoneChan, refeedChan, dataOutChan, &dns.Msg{}, walkE164Resolve, retryWg)
}

func walkE164Insert(tsm *TableStmtMap, wz *e164WalkZone) {
	for num := range wz.numChan {
		tsm.exec("add_num", num.name, num.wildcard)
	}
}

func walkE164Resolve(_ *connCache, _ *dns.Msg, zd *retryWrap[nameData, empty]) (*e164WalkZone, error) {
	wz := &e164WalkZone{
		numChan: make(chan e164Entry, MIDBUFLEN),
		sem:     semaphore.NewWeighted(100),
		wg:      &sync.WaitGroup{},
		pool:    &sync.Pool{},
	}

	wz.pool.New = func() any { return getConnCache() }
	wz.wg.Go(func() { wz.query(zd.val.name, &atomic.Int32{}, 0) })

	go func() {
		wz.wg.Wait()
		close(wz.numChan)
	}()

	return wz, nil
}

func (wz *e164WalkZone) query(name dns.Name, counter *atomic.Int32, depth int) {
	// query current name
	// if ENT, then recurse, increment arg counter, and recurse with new counter
	// if all children return and and counter is zero, write leaf number value to channel

	// if NXDOMAIN, don't do all that

	if depth > 20 {
		return
	}

outer:
	for {
		wz.sem.Acquire(context.Background(), 1)
		connCache := wz.pool.Get().(*connCache)
		msg, err := wz.e164Resolve(name, connCache)
		wz.pool.Put(connCache)
		wz.sem.Release(1)
		if err != nil {
			if errS := err.Error(); !strings.Contains(errS, "EOF") && !strings.Contains(errS, "i/o timeout") {
				log.Printf("e164 query %s err %T: %[2]s", name, err)
			}
			continue
		}

		if msg == nil {
			continue
		}

		switch msg.Rcode {
		case dns.RcodeSuccess:
			break outer
		case dns.RcodeNameError, dns.RcodeServerFailure:
			return
		}

		log.Printf("e164 query %s status code %d", name, msg.Rcode)
	}

	split := name.SplitRaw()
	splitNew := make([]string, len(split)+1)
	copy(splitNew[1:], split)

	// TODO wildcard check with random label, e.g xyzzy.3.7.9.4.9.9.1.5.7.8.0.2.1.1.1.5.9.4.e164.arpa.

	maxLen := 255 - name.EncodedLen() - 1
	splitNew[0] = randStringUpTo(maxLen)
	randName := check1(dns.NameFromLabels(splitNew))

	randMsg := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Opcode:           dns.OpcodeQuery,
			RecursionDesired: true,
		},
		Question: []dns.Question{{
			Qclass: dns.ClassINET,
			Qtype:  dns.TypeCNAME,
			Name:   randName,
		}},
	}

	var gotNxdomain bool

	for range 5 {
		wz.sem.Acquire(context.Background(), 1)
		connCache := wz.pool.Get().(*connCache)
		msg, err := plainResolveRandom(randMsg, connCache)
		wz.pool.Put(connCache)
		wz.sem.Release(1)

		if err != nil {
			if errS := err.Error(); !strings.Contains(errS, "EOF") && !strings.Contains(errS, "i/o timeout") {
				log.Printf("e164 random %s query err %T: %[2]s", randName, err)
			}
			continue
		}

		if msg.Rcode == dns.RcodeNameError {
			gotNxdomain = true
			break
		}
	}

	if !gotNxdomain {
		wz.numChan <- e164Entry{name: nameToNum(name, true), wildcard: 1}
		return
	}

	counter.Add(1)

	const NUMS = "0123456789"

	var wg sync.WaitGroup
	var newCounter atomic.Int32

	for i := range 10 {
		splitNew[0] = NUMS[i : i+1]
		newName := check1(dns.NameFromLabels(splitNew))
		wg.Go(func() { wz.query(newName, &newCounter, depth+1) })
	}

	wg.Wait()

	if counter.Load() != 0 {
		// recursed fine, I guess
		return
	}

	// convert name to num
	var num strings.Builder
	for i := len(split) - 3; i >= 0; i-- {
		num.WriteString(split[i])
	}

	wz.numChan <- e164Entry{name: nameToNum(name, false)}
}

func nameToNum(name dns.Name, wildcard bool) string {
	split := name.SplitRaw()
	var num strings.Builder
	for i := len(split) - 3; i >= 0; i-- {
		num.WriteString(split[i])
	}

	if wildcard {
		num.WriteByte('*')
	}

	return num.String()
}

func (wz *e164WalkZone) e164Resolve(name dns.Name, connCache *connCache) (*dns.Msg, error) {
	msg := dns.Msg{
		MsgHdr: dns.MsgHdr{
			Opcode:           dns.OpcodeQuery,
			RecursionDesired: true,
		},
		Question: []dns.Question{{
			Qclass: dns.ClassINET,
			Qtype:  dns.TypeCNAME,
			Name:   name,
		}},
	}

	msgSetSize(&msg)
	msg.Extra[0].(*dns.OPT).SetDo()

	return plainResolveRandom(&msg, connCache)
}

func randString(length int) string {
	var b strings.Builder
	b.Grow(length)

	const ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789_"
	for range length {
		c := ALPHABET[rand.IntN(len(ALPHABET))]
		_, _ = b.Write([]byte{c})
	}
	return b.String()
}

func randStringUpTo(length int) string {
	length = max(10, min(63, length))
	return randString(length)
}
