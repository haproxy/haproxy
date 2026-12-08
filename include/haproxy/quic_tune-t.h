#ifndef _HAPROXY_QUIC_TUNE_T_H
#define _HAPROXY_QUIC_TUNE_T_H

#ifdef USE_QUIC
#ifndef USE_OPENSSL
#error "Must define USE_OPENSSL"
#endif


/* Default RTT assumed for a path before the first RTT sample (RFC 9002 6.2.2) */
#define QUIC_DFLT_CC_INITIAL_RTT         333 /* milliseconds */
/* Maximum configurable initial RTT. The idle timer is armed for at least 3
 * PTO, which is 9 times the initial RTT before the first RTT sample. This
 * limit keeps this delay far below the maximum timer range.
 */
#define QUIC_MAX_CC_INITIAL_RTT     86400000 /* milliseconds */
/* Default limit of loss detection on a single frame. If exceeded, connection is closed. */
#define QUIC_DFLT_CC_MAX_FRAME_LOSS       10
/* Default congestion window size. 480 kB, equivalent to the legacy value which was 30*bufsize */
#define QUIC_DFLT_CC_MAX_WIN_SIZE  491520
/* Default ratio value applied to a dynamic Packet reorder threshold. */
#define QUIC_DFLT_CC_REORDER_RATIO        50 /* in percent */
/* Default max-idle-timeout advertised via TP */
#define QUIC_DFLT_FE_MAX_IDLE_TIMEOUT   30000 /* milliseconds */
#define QUIC_DFLT_BE_MAX_IDLE_TIMEOUT   30000 /* milliseconds */
/* Default Retry threshold */
#define QUIC_DFLT_SEC_RETRY_THRESHOLD     100 /* in connection openings */
/* Default Stateless Reset rate limit */
#define QUIC_DFLT_SEC_STATELESS_RESET_RATE 1000 /* packets/s, all threads */
/* Default settings related to flow-control */
#define QUIC_DFLT_FE_STREAM_DATA_RATIO     90
#define QUIC_DFLT_BE_STREAM_DATA_RATIO     90
#define QUIC_DFLT_FE_STREAM_MAX_CONCURRENT 100
#define QUIC_DFLT_BE_STREAM_MAX_CONCURRENT 100


#define QUIC_TUNE_FE_LISTEN_OFF    0x00000001
#define QUIC_TUNE_FE_SOCK_PER_CONN 0x00000002

#define QUIC_TUNE_FB_TX_PACING  0x00000001
#define QUIC_TUNE_FB_TX_UDP_GSO 0x00000002
#define QUIC_TUNE_FB_CC_HYSTART 0x00000004
#define QUIC_TUNE_FB_INTEROP    0x00000008

struct quic_tune {
	struct {
		uint cc_cubic_min_losses;
		uint cc_initial_rtt;
		uint cc_max_frame_loss;
		size_t cc_max_win_size;
		uint cc_reorder_ratio;
		uint max_idle_timeout;
		uint sec_glitches_threshold;
		uint sec_retry_threshold;
		uint stream_data_ratio;
		uint stream_max_concurrent;
		uint stream_max_total;
		uint stream_rxbuf;
		uint opts;    /* QUIC_TUNE_FE_* options specific to FE side */
		uint fb_opts; /* QUIC_TUNE_FB_* options shared by both side */
	} fe;

	struct {
		uint cc_cubic_min_losses;
		uint cc_initial_rtt;
		uint cc_max_frame_loss;
		size_t cc_max_win_size;
		uint cc_reorder_ratio;
		uint max_idle_timeout;
		uint sec_glitches_threshold;
		uint stream_data_ratio;
		uint stream_max_concurrent;
		uint stream_rxbuf;
		uint fb_opts; /* QUIC_TUNE_FB_* options shared by both side */
	} be;

	uint64_t mem_tx_max;
	uint sec_stateless_reset_rate; /* max total Stateless Reset pkts/s, all threads (0 = unlimited) */
};

#endif /* USE_QUIC */

#endif /* _HAPROXY_QUIC_TUNE_T_H */
