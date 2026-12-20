#!/bin/sh

check() {
	${HAPROXY_PROGRAM} -vv | grep -E '^Unit tests list :' | grep -q "quic"
}

run() {
	${HAPROXY_PROGRAM} -U quic_enc
	${HAPROXY_PROGRAM} -U quic_tx
	${HAPROXY_PROGRAM} -U quic_tx_initial_cwnd_no_store
	${HAPROXY_PROGRAM} -U quic_hkdf
}

case "$1" in
	"check")
		check
	;;
	"run")
		run
	;;
esac
