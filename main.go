package main

import (
	"database/sql"
	"flag"
	"fmt"
	"log"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

const (
	BUFLEN    = 10_000
	MIDBUFLEN = 100
	CHUNKSIZE = 100_000
)

var (
	args         []string
	tcpOnly      bool
	v6           bool
	tldZone      bool
	noCL         bool
	networksFile string
	netCC        string
	numProcs     int
	retries      int
	nsecForever  bool
)

func check(err error) {
	if err != nil {
		log.Panicf("%T %[1]v", err)
	}
}

func check1[T any](arg1 T, err error) T {
	check(err)
	return arg1
}

type flagData struct {
	description string
	function    func(*sql.DB)
	doAction    bool
}

var flags = map[string]*flagData{
	"parse_lists":       {description: "parse domain lists under lists/", function: parseDomainLists},
	"parse":             {description: "parse zone files under zones/", function: parseZoneFiles},
	"rr_ns":             {description: "extract zone-ns relations from parsed RRs", function: extractNSRR},
	"rr_ip":             {description: "extract name-ip relations from parsed RRs", function: extractIPRR},
	"rr_mx":             {description: "extract name-mx relations from parsed RRs", function: extractMXRR},
	"rr_ptr":            {description: "extract ptr-name relations from parsed RRs", function: extractPTRRR},
	"net_ns":            {description: "fetch zone-ns relations from the internet", function: netNS},
	"net_ip":            {description: "fetch name-IP relations from the internet", function: netIP},
	"net_mx":            {description: "map MX records from the internet", function: resolveMX},
	"net_ptr":           {description: "perform rDNS queries on all saved IP addresses", function: rdns},
	"check_up":          {description: "perform test queries on NSes to mark responsivity of IPs", function: checkUp},
	"nsec_map":          {description: "map nsec statuses of DNS zones on the internet", function: checkNsec},
	"zone_walk":         {description: "perform zone walk on vulnerable zones", function: nsecWalk},
	"nsec3_walk":        {description: "perform nsec3 zone walk", function: nsec3Walk},
	"zone_walk_results": {description: "query record values from walked zones", function: nsecWalkResults},
	"axfr":              {description: "attempt axfr queries on all nameservers for each zone", function: publicAxfr},
	"parent_map_pre":    {description: "prework for mapping names to their parent domains", function: mapZoneParentsPre},
	"parent_map":        {description: "map names to their parent domains", function: mapZoneParents},
	"parent_ns":         {description: "fetch nameservers and glue A/AAAA records directly from a zone's parent zone", function: getParentNS},
	"unregistered":      {description: "check if domain appears in DNS", function: getUnregisteredDomains},
	"psl":               {description: "insert TLDs from PSL", function: insertPSL},
	"validate":          {description: "check if names are valid", function: validateNames},
	"spf":               {description: "attempt to fetch SPF records", function: spf},
	"spf_links":         {description: "attempt to fetch linked SPF records", function: spfLinks},
	"dmarc":             {description: "attempt to fetch DMARC records", function: dmarc},
	"chaos":             {description: "attempt to get info on authoritative nameservers themselves", function: chaosTXT},
	"maybe_zone":        {description: `check whether "maybe-zone" names are zones`, function: maybeZone},
	"zone_ns_ip":        {description: "map out zone<=>ns_ip for AXFR", function: extractZoneNsIP},
	"zone_ns_ip_glue":   {description: "map out zone<=>ns_ip for parent_ns", function: extractZoneNsIPGlue},
	"walk_e164":         {description: "walk e164.arpa. subdomains", function: walkE164},
}

var (
	flagOrder = []string{
		"parse", "parse_lists",
		"check_up",
		"rr_ns", "rr_mx", "rr_ip", "rr_ptr",
		"net_ns", "net_mx", "net_ip", "net_ptr",
		"zone_ns_ip", "zone_ns_ip_glue",
		"nsec_map", "zone_walk", "nsec3_walk", "zone_walk_results",
		"walk_e164",
		"axfr", "psl", "validate", "parent_map_pre", "parent_map", "parent_ns",
		"unregistered", "spf", "spf_links",
		"dmarc",
		"maybe_zone", "chaos",
	}
	directConns = []string{"axfr", "check_up", "parent_ns", "chaos"}
)

func main() {
	db, funcs := getArgs()

	for _, f := range funcs {
		f(db)
	}

	check(db.Close())
}

func getArgs() (*sql.DB, []func(*sql.DB)) {
	flagsCheck()
	for flagName, flagD := range flags {
		flag.BoolVar(&flagD.doAction, flagName, false, flagD.description)
	}

	var allowDirectConns bool
	var dbName string

	flag.StringVar(&networksFile, "net_file", "", "path to TSV file with country codes and subnets to scan")
	flag.StringVar(&netCC, "cc", "", "country code to filter for from net_file in in_addr")
	flag.StringVar(&dbName, "db", "test.sqlite3", "path to sqlite3 database file")
	flag.BoolVar(&tcpOnly, "tcp", false, "only use TCP connections")
	flag.BoolVar(&v6, "v6", false, "allow implicit v6 connections (e.g AXFR)")
	flag.BoolVar(&allowDirectConns, "direct_conns", false, "allow direct connections to servers besides the configured nameservers")
	flag.BoolVar(&tldZone, "tld_zone", false, "treat parsed zone files as up-to-date zone file from TLD")
	flag.BoolVar(&nsecForever, "nsec_forever", false, "retry nsec walk forever")

	if hasOpenCL {
		flag.BoolVar(&noCL, "nocl", false, "use fallback non-OpenCL implementation for NSEC3 walking")
	} else {
		noCL = true
	}

	flag.IntVar(&numProcs, "num_procs", runtime.GOMAXPROCS(0), "number of parallel threads to use for a variety of tasks")

	flag.Parse()
	args = flag.Args()

	if (networksFile == "" && netCC != "") || (networksFile != "" && netCC == "") {
		flag.Usage()
		fmt.Fprint(os.Stderr, "\nenter none or both of net_file and cc\n")
		os.Exit(1)
	}

	if !anyFlagSet() {
		flag.Usage()
		fmt.Fprint(os.Stderr, "\nenter at least one action to perform\n")
		os.Exit(1)
	}

	if !allowDirectConns {
		var triggeringFlags []string
		for _, key := range directConns {
			if flags[key].doAction {
				triggeringFlags = append(triggeringFlags, "-"+key)
			}
		}

		if len(triggeringFlags) > 0 {
			s := strings.Join(triggeringFlags, ", ")
			fmt.Fprintf(os.Stderr, "safety check: use -direct_conns to permit direct connections to nameservers (required by the flag(s): %s)\n", s)
			os.Exit(1)
		}
	}

	netCC = strings.ToUpper(netCC)
	readConfig()

	connstring := fmt.Sprintf("file:%s?_journal_mode=WAL&mode=rwc", dbName)
	db := check1(sql.Open("sqlite3", connstring))

	initDb(db)

	var funcs []func(*sql.DB)

	for _, flagKey := range flagOrder {
		if flagD := flags[flagKey]; flagD.doAction {
			funcs = append(funcs, flagD.function)
		}
	}

	return db, funcs
}

func anyFlagSet() bool {
	for _, flagD := range flags {
		if flagD.doAction {
			return true
		}
	}
	return false
}

func flagsCheck() {
	mapFlags := slices.Sorted(maps.Keys(flags))
	flagOrderS := slices.Clone(flagOrder)
	slices.Sort(flagOrderS)

	if !slices.Equal(mapFlags, flagOrderS) {
		log.Panic("flags map and flagOrder map mismatch")
	}
}
