#!/bin/bash

db=$(mktemp ./e164_walk.XXXXXX.sqlite3)

source lib.sh

main() {
    # insert e164 root
    init_db
    insert_zone e164.arpa.
    get_ns_ips

    # get e164 prefix roots
    scan -axfr -direct_conns
    scan -rr_{ns,ip}

    scan -walk_e164

    sqlite3 $db 'SELECT num FROM e164_number ORDER BY num'
    rm $db
}

main $*