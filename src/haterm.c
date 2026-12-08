#define _GNU_SOURCE
#include <fcntl.h>

#include <haproxy/buf.h>
#include <haproxy/cfgparse.h>
#include <haproxy/chunk.h>
#include <haproxy/compat.h>
#include <haproxy/global.h>
#include <haproxy/hstream-t.h>
#include <haproxy/http_htx.h>
#include <haproxy/http.h>
#include <haproxy/intops.h>
#include <haproxy/istbuf.h>
#include <haproxy/pipe.h>
#include <haproxy/pool.h>
#include <haproxy/proxy.h>
#include <haproxy/sc_strm.h>
#include <haproxy/stconn-t.h>
#include <haproxy/stream.h>
#include <haproxy/task-t.h>
#include <haproxy/trace.h>
#include <haproxy/version.h>
#include <haproxy/xxhash.h>

DECLARE_TYPED_POOL(pool_head_hstream, "hstream", struct hstream);

/* haterm stream state flags */
#define HS_ST_IN_ALLOC          0x0001
#define HS_ST_OUT_ALLOC         0x0002
#define HS_ST_CONN_ERROR        0x0004
#define HS_ST_HTTP_GOT_HDRS     0x0008
#define HS_ST_HTTP_HELP         0x0010
#define HS_ST_HTTP_EXPECT       0x0020
#define HS_ST_HTTP_RESP_SL_SENT 0x0040
#define HS_ST_OPT_CHUNK_RES     0x0080 /* chunk-encoded response (?k=1) */
#define HS_ST_OPT_REQ_AFTER_RES 0x0100 /* drain the request payload after the response (?A=1) */
#define HS_ST_OPT_RANDOM_RES    0x0200 /* random response (?R=1) */
#define HS_ST_OPT_NO_CACHE      0x0400 /* non-cacheable response (?c=0) */
#define HS_ST_OPT_NO_SPLICING   0x0800 /* no splicing (?S=1) */
#define HS_ST_HTTP_EOM_RCVD     0x1000 /* EOM received */
#define HS_ST_HTTP_EOM_SENT     0x2000 /* EOM sent */
#define HS_ST_OPT_ETAG          0x4000 /* send an ETag header (?e=1) */
#define HS_ST_OPT_NO_VERBOSE    0x8000 /* no X-req and X-rsp headers (?v=0) */
#define HS_ST_OPT_ABORT        0x10000 /* abort the response (?a=) */
#define HS_ST_OPT_ABORT_CONN   0x20000 /* abort the whole connection (?G=1) */

const char *HTTP_HELP =
	"HAProxy's dummy HTTP server for benchmarks - version " HAPROXY_VERSION ".\n"
        "All integer argument values are in the form [digits]*[kmgr] (r=random(0..1)).\n"
        "The following arguments are supported to override the default objects :\n"
        " - /? or /?h         show this help.\n"
        " - /?s=<size>        return <size> bytes.\n"
        "                     E.g. /?s=20k\n"
        " - /?r=<retcode>     present <retcode> as the HTTP return code.\n"
        "                     E.g. /?r=404\n"
        " - /?Q=<code>:<weight>[:<code>:<weight>...]\n"
        "                     present one of the <code> return codes, chosen\n"
        "                     following the weights, instead of r.\n"
        "                     E.g. /?Q=200:95:503:5\n"
        " - /?c=<cache>       set the return as not cacheable if <1.\n"
        "                     E.g. /?c=0\n"
        " - /?A=<req-after>   drain the request body after sending the response.\n"
        "                     E.g. /?A=1\n"
        " - /?C=<close>       force the response to use close if >0.\n"
        "                     E.g. /?C=1\n"
        " - /?K=<keep-alive>  force the response to use keep-alive if >0.\n"
        "                     E.g. /?K=1\n"
        " - /?Y=<permille>    force the close for this share in 1/1000 of the\n"
        "                     responses (HTTP/1 only).\n"
        "                     E.g. /?Y=50 for 5% of the responses\n"
        " - /?a=<bytes>       abort the response after <bytes> bytes of payload\n"
        "                     (close, RST_STREAM or RESET_STREAM).\n"
        "                     E.g. /?s=1m&a=100k\n"
        " - /?F=<permille>    only abort this share in 1/1000 of the responses\n"
        "                     (0 disables).\n"
        "                     E.g. /?s=1m&a=100k&F=10 for 1% of the responses\n"
        " - /?G=<enable>      abort the whole connection instead of the response\n"
        "                     if >0 (GOAWAY for HTTP/2, CONNECTION_CLOSE for\n"
        "                     HTTP/3).\n"
        " - /?t=<time>        wait <time> milliseconds before responding.\n"
        "                     E.g. /?t=500\n"
        " - /?T=<time>        wait <time> milliseconds for the share set by X.\n"
        " - /?X=<permille>    share in 1/1000 of the requests waiting T instead of t.\n"
        "                     E.g. /?t=5&T=500&X=10 for 1% of the requests at 500 ms\n"
        " - /?d=<form>        spread the response wait as a mean: 0 fixed,\n"
        "                     1 exponential, 2 lognormal. The wait results\n"
        "                     from t, T, W or l.\n"
        "                     E.g. /?t=100&d=1\n"
        " - /?W=<ms>:<weight>[:<ms>:<weight>...]\n"
        "                     wait one of the <ms> times, chosen following the\n"
        "                     weights, instead of t.\n"
        "                     E.g. /?W=1:90:50:9:500:1\n"
        " - /?l=<us>          wait <us> microseconds more for each other request\n"
        "                     in progress, all threads together.\n"
        "                     E.g. /?t=5&l=200\n"
        " - /?k=<enable>      Enable transfer encoding chunked with only one chunk if >0 (disable fast-forward and splicing).\n"
        " - /?p=<size>        Make pieces no larger than this if >0, with a pause of\n"
        "                     0 to 15 ms between them (disable fast-forward and\n"
        "                     splicing).\n"
        "                     E.g. /?s=64k&p=1k\n"
        " - /?P=<time>        pause <time> milliseconds after responding (delays\n"
        "                     the close and the next request of the connection).\n"
        "                     E.g. /?P=100\n"
        " - /?b=<bodylen>     <0: send content-length; 0: don't; >0: send this value.\n"
        "                     E.g. /?b=0   /?b=100k\n"
        " - /?S=<enable>      Disable use of splice() to send data if <1.\n"
        " - /?R=<enable>      Enable sending random data if >0.\n"
        " - /?e=<enable>      Send an ETag header if >0, made of a hash of the URI\n"
        "                     seeded with <enable>.\n"
        " - /?v=<verbose>     Send the X-req and X-rsp headers if >0 (default).\n"
        " - /?B=<maxbody>     Respond once <maxbody> bytes of the request body were\n"
        "                     received, the rest is drained after the response.\n"
        "                     E.g. /?B=10000\n"
        "\n"
        "Note that those arguments may be cumulated on one line separated by a set of\n"
        "delimiters among [&?,;/] :\n"
        " -  GET /?s=20k&c=1&t=700&K=30r HTTP/1.0\n"
        " -  GET /?r=500?s=0?c=0?t=1000 HTTP/1.0\n"
        "\n";

/* Size in bytes of the prebuilts response buffers */
#define RESPSIZE 16384
/* Number of windows of response payload which may be sent in a row, before
 * leaving the place to other tasks.
 */
#define HS_MAX_WINDOWS 8
/* Number of bytes by body response line */
#define HS_COMMON_RESPONSE_LINE_SZ 50
static char common_response[RESPSIZE];
static char common_chunk_resp[RESPSIZE];
/* number of haterm streams in progress, all threads together (?l=) */
static unsigned int hs_active_streams;
static char *random_resp;
static int random_resp_len = RESPSIZE;
/* node name reported in the X-rsp header */
static char *node;

/* Response time multipliers for the exponential distribution ("d=1"): entry
 * <i> is 1024 * -ln(1 - (i + 0.5) / 256), i.e. 1024 times the inverse of the
 * cumulative distribution function of an exponential distribution of mean 1,
 * taken in the middle of 256 slices. The mean of the table is about 1024.
 */
static const unsigned short hs_exp_tab[256] = {
	    2,     6,    10,    14,    18,    22,    26,    30,
	   35,    39,    43,    47,    51,    55,    60,    64,
	   68,    73,    77,    81,    85,    90,    94,    99,
	  103,   107,   112,   116,   121,   125,   130,   134,
	  139,   144,   148,   153,   158,   162,   167,   172,
	  176,   181,   186,   191,   196,   200,   205,   210,
	  215,   220,   225,   230,   235,   240,   245,   250,
	  255,   260,   266,   271,   276,   281,   287,   292,
	  297,   303,   308,   313,   319,   324,   330,   335,
	  341,   347,   352,   358,   364,   369,   375,   381,
	  387,   392,   398,   404,   410,   416,   422,   428,
	  434,   441,   447,   453,   459,   465,   472,   478,
	  484,   491,   497,   504,   510,   517,   524,   530,
	  537,   544,   551,   558,   565,   572,   579,   586,
	  593,   600,   607,   614,   622,   629,   636,   644,
	  651,   659,   667,   674,   682,   690,   698,   706,
	  714,   722,   730,   738,   746,   755,   763,   772,
	  780,   789,   797,   806,   815,   824,   833,   842,
	  851,   860,   870,   879,   889,   898,   908,   917,
	  927,   937,   947,   957,   968,   978,   988,   999,
	 1010,  1020,  1031,  1042,  1054,  1065,  1076,  1088,
	 1099,  1111,  1123,  1135,  1147,  1160,  1172,  1185,
	 1197,  1210,  1224,  1237,  1250,  1264,  1278,  1292,
	 1306,  1321,  1335,  1350,  1365,  1380,  1396,  1412,
	 1428,  1444,  1460,  1477,  1494,  1512,  1529,  1547,
	 1565,  1584,  1603,  1622,  1642,  1662,  1683,  1704,
	 1725,  1747,  1769,  1792,  1815,  1839,  1863,  1888,
	 1914,  1940,  1967,  1995,  2023,  2052,  2082,  2113,
	 2145,  2179,  2213,  2248,  2285,  2322,  2362,  2403,
	 2445,  2490,  2537,  2585,  2637,  2690,  2747,  2808,
	 2872,  2940,  3013,  3092,  3177,  3270,  3373,  3487,
	 3615,  3762,  3933,  4138,  4395,  4740,  5263,  6388,
};

/* Response time multipliers for the lognormal distribution ("d=2"): entry
 * <i> is 1024 * exp(-0.5 + Q((i + 0.5) / 256)), where Q is the inverse of
 * the cumulative distribution function of the standard normal distribution,
 * i.e. a lognormal distribution of mean 1 with sigma=1, taken in the middle
 * of 256 slices. The mean of the table is about 1024.
 */
static const unsigned short hs_lognormal_tab[256] = {
	   35,    50,    60,    68,    76,    82,    88,    94,
	   99,   104,   109,   114,   119,   123,   127,   132,
	  136,   140,   144,   148,   152,   156,   160,   164,
	  168,   172,   176,   180,   183,   187,   191,   195,
	  198,   202,   206,   210,   213,   217,   221,   224,
	  228,   232,   235,   239,   243,   247,   250,   254,
	  258,   261,   265,   269,   273,   276,   280,   284,
	  288,   291,   295,   299,   303,   307,   311,   314,
	  318,   322,   326,   330,   334,   338,   342,   346,
	  350,   354,   358,   362,   366,   371,   375,   379,
	  383,   387,   392,   396,   400,   404,   409,   413,
	  418,   422,   427,   431,   436,   440,   445,   449,
	  454,   459,   463,   468,   473,   478,   483,   487,
	  492,   497,   502,   507,   513,   518,   523,   528,
	  533,   539,   544,   549,   555,   560,   566,   571,
	  577,   583,   589,   594,   600,   606,   612,   618,
	  624,   630,   636,   643,   649,   655,   662,   668,
	  675,   682,   688,   695,   702,   709,   716,   723,
	  731,   738,   745,   753,   760,   768,   776,   783,
	  791,   799,   807,   816,   824,   833,   841,   850,
	  859,   867,   877,   886,   895,   904,   914,   924,
	  934,   944,   954,   964,   975,   985,   996,  1007,
	 1018,  1030,  1041,  1053,  1065,  1077,  1089,  1102,
	 1115,  1128,  1141,  1155,  1169,  1183,  1197,  1212,
	 1227,  1242,  1258,  1274,  1290,  1307,  1324,  1341,
	 1359,  1377,  1396,  1415,  1435,  1455,  1476,  1497,
	 1519,  1542,  1565,  1589,  1613,  1638,  1665,  1691,
	 1719,  1748,  1778,  1809,  1840,  1874,  1908,  1944,
	 1981,  2020,  2060,  2103,  2147,  2193,  2242,  2294,
	 2348,  2405,  2466,  2530,  2599,  2672,  2751,  2835,
	 2927,  3026,  3135,  3255,  3387,  3535,  3702,  3894,
	 4116,  4380,  4701,  5105,  5642,  6417,  7723, 11127,
};

#if defined(USE_LINUX_SPLICE)
/* each thread has its own one, so that they do not wait for each other */
static THREAD_LOCAL struct pipe *master_pipe = NULL;
static THREAD_LOCAL size_t master_pipesize = 0;

static void hstream_setup_master_pipe(void);
#endif

static size_t hstream_add_ff_data(struct hstream *hs, struct sedesc *sd, unsigned long long len);
static size_t hstream_add_htx_data(struct hstream *hs, struct htx *htx, unsigned long long len);

static const struct trace_event hterm_trace_events[] __maybe_unused = {
#define HS_EV_HSTRM_NEW      (1ULL << 0)
	{ .mask = HS_EV_HSTRM_NEW,      .name = "hstrm_new",      .desc = "new haterm stream" },
#define HS_EV_PROCESS_HSTRM  (1ULL << 1)
	{ .mask = HS_EV_PROCESS_HSTRM,  .name = "process_hstrm",  .desc = "haterm stream processing" },
#define HS_EV_HSTRM_SEND     (1ULL << 2)
	{ .mask = HS_EV_HSTRM_SEND,     .name = "hstrm_send",     .desc = "haterm stream sending" },
#define HS_EV_HSTRM_RECV     (1ULL << 3)
	{ .mask = HS_EV_HSTRM_RECV,     .name = "hstrm_recv",     .desc = "haterm stream receiving" },
#define HS_EV_HSTRM_IO_CB    (1ULL << 4)
	{ .mask = HS_EV_HSTRM_IO_CB,    .name = "hstrm_io_cb",    .desc = "haterm stream I/O callback call" },
#define HS_EV_HSTRM_RESP     (1ULL << 5)
	{ .mask = HS_EV_HSTRM_RESP,     .name = "hstrm_resp",     .desc = "build a HTTP response" },
#define HS_EV_HSTRM_ADD_DATA (1ULL << 6)
	{ .mask = HS_EV_HSTRM_ADD_DATA, .name = "hstrm_add_data", .desc = "add data to HTX haterm stream" },
};

#if defined(USE_TRACE)

#define TRACE_SOURCE &trace_haterm
struct trace_source trace_haterm;
static void hterm_trace(enum trace_level level, uint64_t mask, const struct trace_source *src,
                        const struct ist where, const struct ist func,
                        const void *a1, const void *a2, const void *a3, const void *a4);

static const struct  name_desc hterm_trace_logon_args[4] = {
	/* arg1 */ { /* already used by the haterm stream */ },
	/* arg2 */ {
		.name="haterm",
		.desc="haterm server",
	},
	/* arg3 */ { },
	/* arg4 */ { }
};

static const struct name_desc hterm_trace_decoding[] = {
#define HATERM_VERB_CLEAN 1
	{ .name = "clean", .desc = "only user-friendly stuff, generally suitable for level \"user\"" },
};

struct trace_source trace_haterm = {
	.name = IST("haterm"),
	.desc = "haterm",
	/* TRACE()'s first argument is always a haterm stream */
	.arg_def = TRC_ARG1_HSTRM,
	.default_cb = hterm_trace,
	.known_events = hterm_trace_events,
	.lockon_args = hterm_trace_logon_args,
	.decoding = hterm_trace_decoding,
	.report_events = ~0, /* report everything by default */
};

INITCALL1(STG_REGISTER, trace_register_source, TRACE_SOURCE);

static void hterm_trace(enum trace_level level, uint64_t mask, const struct trace_source *src,
                        const struct ist where, const struct ist func,
                        const void *a1, const void *a2, const void *a3, const void *a4)
{
	const struct hstream *hs = a1;

	chunk_appendf(&trace_buf, " hs@%p ", hs);
	if (hs) {
		chunk_appendf(&trace_buf, " flags=0x%04x res=%u req=%u req_size=%llu to_write=%llu",
		              hs->flags, (unsigned int)b_data(&hs->res), (unsigned int)b_data(&hs->res),
		              hs->req_size, hs->to_write);
	}

}

#endif /* USE_TRACE */

int hstream_buf_available(void *target)
{
	struct hstream *hs = target;

	BUG_ON(!hs->sc);

	if ((hs->flags & HS_ST_IN_ALLOC) && b_alloc(&hs->req, DB_CHANNEL)) {
		hs->flags &= ~HS_ST_IN_ALLOC;
		TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
		task_wakeup(hs->task, TASK_WOKEN_IO);
		return 1;
	}

	if ((hs->flags & HS_ST_OUT_ALLOC) && b_alloc(&hs->res, DB_CHANNEL)) {
		hs->flags &= ~HS_ST_OUT_ALLOC;
		TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
		task_wakeup(hs->task, TASK_WOKEN_IO);
		return 1;
	}

	return 0;
}

/* The frontend counters are usually updated by the stream and the HTTP
 * analysers, which haterm bypasses. These functions update them the same way,
 * so that "show stat" and the exporters report the haterm requests, their
 * status and their bytes.
 */

/* Counts one more request of HTTP version <http_ver> (1, 2, 3, or 0) */
static inline void hstream_count_req(struct hstream *hs, unsigned int http_ver)
{
	proxy_inc_fe_req_ctr(hs->sess->listener, hs->sess->fe, http_ver);
}

/* Counts one more response with the <status> code */
static inline void hstream_count_rsp(struct hstream *hs, int status)
{
	int n = status / 100;

	if (n < 1 || n > 5)
		n = 0;
	if (hs->sess->fe_tgcounters)
		_HA_ATOMIC_INC(&hs->sess->fe_tgcounters->p.http.rsp[n]);
}

/* Counts <bytes> more request bytes. haterm is both the frontend and the
 * server, so they count as received from the client and sent to the server,
 * as for a proxy.
 */
static inline void hstream_count_bytes_in(struct hstream *hs, ullong bytes)
{
	if (!bytes)
		return;
	if (hs->sess->fe_tgcounters) {
		_HA_ATOMIC_ADD(&hs->sess->fe_tgcounters->req_in, bytes);
		_HA_ATOMIC_ADD(&hs->sess->fe_tgcounters->req_out, bytes);
	}
	if (hs->sess->li_tgcounters) {
		_HA_ATOMIC_ADD(&hs->sess->li_tgcounters->req_in, bytes);
		_HA_ATOMIC_ADD(&hs->sess->li_tgcounters->req_out, bytes);
	}
}

/* Counts <bytes> more response bytes, as received from the server ("bout")
 * and sent to the client.
 */
static inline void hstream_count_bytes_out(struct hstream *hs, ullong bytes)
{
	if (!bytes)
		return;
	if (hs->sess->fe_tgcounters) {
		_HA_ATOMIC_ADD(&hs->sess->fe_tgcounters->res_in, bytes);
		_HA_ATOMIC_ADD(&hs->sess->fe_tgcounters->res_out, bytes);
	}
	if (hs->sess->li_tgcounters) {
		_HA_ATOMIC_ADD(&hs->sess->li_tgcounters->res_in, bytes);
		_HA_ATOMIC_ADD(&hs->sess->li_tgcounters->res_out, bytes);
	}
}

/* Allocate a buffer. If it fails, it adds the stream in buffer wait queue */
struct buffer *hstream_get_buf(struct hstream *hs, struct buffer *bptr)
{
	struct buffer *buf = NULL;

	if (likely(!LIST_INLIST(&hs->buf_wait.list)) &&
	    unlikely((buf = b_alloc(bptr, DB_CHANNEL)) == NULL)) {
		b_queue(DB_CHANNEL, &hs->buf_wait, hs, hstream_buf_available);
	}

	return buf;
}

/* Release a buffer, if any, and try to wake up entities waiting in the buffer
 * wait queue.
 */
void hstream_release_buf(struct hstream *hs, struct buffer *bptr)
{
	if (bptr->size) {
		b_free(bptr);
		offer_buffers(hs->buf_wait.target, 1);
	}
}

/* Release <hs> haterm stream */
void hstream_free(struct hstream *hs)
{
	_HA_ATOMIC_DEC(&hs_active_streams);
	sc_destroy(hs->sc);
	hstream_release_buf(hs, &hs->res);
	hstream_release_buf(hs, &hs->req);
	pool_free(pool_head_hstream, hs);
}

struct task *sc_hstream_io_cb(struct task *t, void *ctx, unsigned int state)
{
	struct stconn *sc = ctx;
	struct connection *conn;
	struct hstream *hs = __sc_hstream(sc);

	TRACE_ENTER(HS_EV_HSTRM_IO_CB, hs);

	conn = sc_conn(sc);
	if (unlikely(!conn || conn->flags & CO_FL_ERROR || sc_ep_test(sc, SE_FL_ERROR))) {
		TRACE_ERROR("connection error", HS_EV_HSTRM_IO_CB, hs);
		hs->flags |= HS_ST_CONN_ERROR;
		task_wakeup(hs->task, TASK_WOKEN_IO);
	}

	if ((hs->flags & (HS_ST_HTTP_EOM_SENT|HS_ST_HTTP_EOM_RCVD)) != (HS_ST_HTTP_EOM_SENT|HS_ST_HTTP_EOM_RCVD) ||
	    !htx_is_empty(htxbuf(&hs->req)) || !htx_is_empty(htxbuf(&hs->res))) {
		TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
		task_wakeup(hs->task, TASK_WOKEN_IO);
	}
	TRACE_LEAVE(HS_EV_HSTRM_IO_CB, hs);
	return t;
}

/* Counts the request body bytes in <htx> for the ?B= argument. Once
 * <req_maxbody> bytes were received, the rest of the body is drained after
 * the response, as with ?A=1. Returns 1 when this switch happens, 0 if not.
 */
static int hstream_check_maxbody(struct hstream *hs, struct htx *htx)
{
	struct htx_blk *blk;

	if (hs->req_maxbody < 0 || (hs->flags & (HS_ST_OPT_REQ_AFTER_RES|HS_ST_HTTP_EOM_SENT)))
		return 0;

	for (blk = htx_get_head_blk(htx); blk; blk = htx_get_next_blk(htx, blk)) {
		if (htx_get_blk_type(blk) == HTX_BLK_DATA)
			hs->body_rcvd += htx_get_blksz(blk);
	}

	if (hs->body_rcvd < hs->req_maxbody)
		return 0;

	hs->flags |= HS_ST_OPT_REQ_AFTER_RES;
	return 1;
}

static int hstream_htx_buf_rcv(struct connection *conn, struct hstream *hs)
{
	int ret = 0;
	struct buffer *buf;
	size_t max, read = 0, cur_read = 0;
	int fin = 0, enough = 0;

	TRACE_ENTER(HS_EV_HSTRM_RECV, hs);

	if (hs->sc->wait_event.events & SUB_RETRY_RECV) {
		TRACE_DEVEL("subscribed for RECV, waiting for data", HS_EV_HSTRM_RECV, hs);
		goto wait_more_data;
	}

	if (sc_ep_test(hs->sc, SE_FL_EOS)) {
		TRACE_STATE("end of stream", HS_EV_HSTRM_RECV, hs);
		goto end_recv;
	}

	if (hs->flags & HS_ST_IN_ALLOC) {
		TRACE_STATE("waiting for input buffer", HS_EV_HSTRM_RECV, hs);
		goto wait_more_data;
	}

	buf = hstream_get_buf(hs, &hs->req);
	if (!buf) {
		TRACE_STATE("waiting for input buffer", HS_EV_HSTRM_RECV, hs);
		hs->flags |= HS_ST_IN_ALLOC;
		goto wait_more_data;
	}

	while (sc_ep_test(hs->sc, SE_FL_RCV_MORE) ||
	       (!(conn->flags & CO_FL_ERROR) && !sc_ep_test(hs->sc, SE_FL_ERROR | SE_FL_EOS))) {
		htx_reset(htxbuf(&hs->req));
		max = htx_free_space(htxbuf(&hs->req));
		sc_ep_clr(hs->sc, SE_FL_WANT_ROOM);
		read = CALL_MUX_WITH_RET(conn->mux, rcv_buf(hs->sc, &hs->req, max, 0));
		cur_read += read;
		if (!htx_expect_more(htxbuf(&hs->req))) {
			fin = 1;
			hs->flags |= HS_ST_HTTP_EOM_RCVD;
			hs->req_eom_ns = now_ns;
			break;
		}

		if (hstream_check_maxbody(hs, htxbuf(&hs->req))) {
			enough = 1;
			break;
		}

		if (!read)
			break;
	}
	hstream_count_bytes_in(hs, cur_read);

 end_recv:
	if (cur_read)
		sc_ep_report_read_activity(hs->sc);

	if (((conn->flags & CO_FL_ERROR) || sc_ep_test(hs->sc, SE_FL_ERROR))) {
		hs->flags |= HS_ST_CONN_ERROR;
		TRACE_ERROR("connection error during recv", HS_EV_HSTRM_RECV, hs);
		goto stop;
	}
	else if (!fin && !enough && !sc_ep_test(hs->sc, SE_FL_ERROR | SE_FL_EOS)) {
		TRACE_DEVEL("subscribing for read data", HS_EV_HSTRM_RECV, hs);
		conn->mux->subscribe(hs->sc, SUB_RETRY_RECV, &hs->sc->wait_event);
		goto wait_more_data;
	}

	ret = 1;
 leave:
	hstream_release_buf(hs, &hs->req);
	TRACE_PRINTF(TRACE_LEVEL_PROTO, HS_EV_HSTRM_RECV, hs, 0, 0, 0,
	             "data received (%llu) ret=%d read=%d fin=%d",
	             (unsigned long long)cur_read, ret, (int)read, fin);
	TRACE_LEAVE(HS_EV_HSTRM_RECV, hs);
	return ret;
 stop:
	ret = 2;
	goto leave;
 wait_more_data:
	ret = 3;
	goto leave;
}

static int hstream_ff_snd(struct connection *conn, struct hstream *hs)
{
	size_t len, added;
	unsigned int nego_flags = NEGO_FF_FL_NONE;
	struct sedesc *sd = hs->sc->sedesc;
	int windows = HS_MAX_WINDOWS;
	int may_splice;
	int ret = 0;

	/* First try to resume FF */
	if (se_have_ff_data(sd)) {
		ret = CALL_MUX_WITH_RET(conn->mux, resume_fastfwd(hs->sc, 0));
		if (ret > 0)
			sd->iobuf.flags &= ~IOBUF_FL_FF_BLOCKED;

		if (se_have_ff_data(sd)) {
			/* The master pipe always starts at offset 0, so do not
			 * start another splice before the pipe is drained.
			 */
			conn->mux->subscribe(hs->sc, SUB_RETRY_SEND, &hs->sc->wait_event);
			goto out;
		}
	}

	nego_flags |= NEGO_FF_FL_EXACT_SIZE;
	may_splice = 0;
#if defined(USE_LINUX_SPLICE)
	if (!(hs->flags & (HS_ST_OPT_NO_SPLICING|HS_ST_OPT_RANDOM_RES)))
		hstream_setup_master_pipe();
	may_splice = ((global.tune.options & GTUNE_USE_SPLICE) && master_pipe &&
	              !(hs->flags & (HS_ST_OPT_NO_SPLICING|HS_ST_OPT_RANDOM_RES)));
#endif
 again:
	/* The master pipe starts with a full line, hence it may only be used
	 * between two lines.
	 */
	nego_flags &= ~NEGO_FF_FL_MAY_SPLICE;
	if (may_splice && !(sd->iobuf.flags & IOBUF_FL_NO_SPLICING) &&
	    !(hs->body_added % HS_COMMON_RESPONSE_LINE_SZ))
		nego_flags |= NEGO_FF_FL_MAY_SPLICE;

	len = se_nego_ff(sd, &BUF_NULL, hs->to_write, nego_flags);
	if (sd->iobuf.flags & IOBUF_FL_NO_FF) {
		TRACE_DEVEL("Fast-forwarding not supported by endpoint, disable it", HS_EV_HSTRM_RESP, hs);
		goto abort;
	}
	if (sd->iobuf.flags & IOBUF_FL_FF_BLOCKED) {
		TRACE_DEVEL("Fast-forwarding blocked", HS_EV_HSTRM_RESP, hs);
		goto out;
	}

#if defined(USE_LINUX_SPLICE)
	if (sd->iobuf.pipe && (nego_flags & NEGO_FF_FL_MAY_SPLICE)) {
		BUG_ON(master_pipesize == 0 || master_pipe == NULL);
		if (len > master_pipesize)
			len = master_pipesize;
		if (len < hs->to_write)
			len -= len % HS_COMMON_RESPONSE_LINE_SZ;
		ret = tee(master_pipe->cons, sd->iobuf.pipe->prod, len, SPLICE_F_NONBLOCK);
		if (ret > 0) {
			sd->iobuf.pipe->data += ret;
			hs->to_write -= ret;
			hs->body_added += ret;
			hstream_count_bytes_out(hs, ret);
		}
		if (!hs->to_write && !(hs->flags & HS_ST_OPT_ABORT)) {
			sd->iobuf.flags |= IOBUF_FL_EOI;
			hs->flags |= HS_ST_HTTP_EOM_SENT;
		}
		goto done;
	}
#endif
	added = hstream_add_ff_data(hs, sd, len);
	hs->to_write -= added;
	hstream_count_bytes_out(hs, added);
	if (!hs->to_write && !(hs->flags & HS_ST_OPT_ABORT)) {
		sd->iobuf.flags |= IOBUF_FL_EOI;
		hs->flags |= HS_ST_HTTP_EOM_SENT;
	}

  done:
	if (se_done_ff(sd) != 0 || !(sd->iobuf.flags & (IOBUF_FL_FF_BLOCKED|IOBUF_FL_FF_WANT_ROOM))) {
		/* Something was forwarding or the consumer states it is not
		 * blocked anymore, don't reclaim more room */
	}

	if (se_have_ff_data(sd)) {
		TRACE_DEVEL("data not fully sent, wait", HS_EV_HSTRM_SEND, hs);
		conn->mux->subscribe(hs->sc, SUB_RETRY_SEND, &hs->sc->wait_event);
	}
	else if (!(hs->flags & HS_ST_HTTP_EOM_SENT)) {
		/* everything was sent, there is room for more */
		if (--windows && !(sd->iobuf.flags & (IOBUF_FL_FF_BLOCKED|IOBUF_FL_FF_WANT_ROOM)))
			goto again;
		TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
		task_wakeup(hs->task, TASK_WOKEN_IO);
	}
  out:
	return ret;

  abort:
	return -1;
}

/* Send HTX data prepared for <hs> haterm stream from <conn> connection */
static int hstream_htx_buf_snd(struct connection *conn, struct hstream *hs)
{
	struct stconn *sc = hs->sc;
	int ret = 0;
	int nret;

	TRACE_ENTER(HS_EV_HSTRM_SEND, hs);

	if (!htxbuf(&hs->res)->data) {
		/* This is possible after having drained the body, so after
		 * having sent the response here when HS_ST_OPT_REQ_AFTER_RES flag is set.
		 */
		ret = 1;
		goto out;
	}

	nret = CALL_MUX_WITH_RET(conn->mux, snd_buf(hs->sc, &hs->res, htxbuf(&hs->res)->data, 0));
	if (nret > 0)
		hstream_count_bytes_out(hs, nret);
	else {
		if (hs->flags & HS_ST_CONN_ERROR ||
		    conn->flags & CO_FL_ERROR || sc_ep_test(sc, SE_FL_ERROR)) {
			TRACE_DEVEL("connection error during send", HS_EV_HSTRM_SEND, hs);
			goto out;
		}
	}

	/* The HTX data are not fully sent if the last HTX data
	 * were not fully transferred or if there are remaining data
	 * to send (HS_ST_HTTP_EOM_SENT flag set).
	 */
	if (!htx_is_empty(htxbuf(&hs->res))) {
		sc_ep_report_blocked_send(sc, nret > 0);
		TRACE_DEVEL("data not fully sent, wait", HS_EV_HSTRM_SEND, hs);
		conn->mux->subscribe(sc, SUB_RETRY_SEND, &sc->wait_event);
	}
	else {
		if (nret > 0)
			sc_ep_report_send_activity(sc);
		if (!(hs->flags & HS_ST_HTTP_EOM_SENT)) {
			TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
			task_wakeup(hs->task, TASK_WOKEN_IO);
		}
	}

	ret = 1;
 out:
	if (htx_is_empty(htxbuf(&hs->res)) || ret == 0) {
		TRACE_DEVEL("releasing underlying buffer", HS_EV_HSTRM_SEND, hs);
		hstream_release_buf(hs, &hs->res);
	}

	TRACE_LEAVE(HS_EV_HSTRM_SEND, hs);
	return ret;
}

/* Build the help response for <hs> haterm stream.
 * Return 1 if succeed, 0 if not.
 */
static int hstream_build_http_help_resp(struct hstream *hs)
{
	int ret = 0;
	struct buffer *buf;
	struct htx *htx;
	unsigned int flags = HTX_SL_F_IS_RESP | HTX_SL_F_XFER_LEN;
	struct htx_sl *sl;

	TRACE_ENTER(HS_EV_HSTRM_SEND, hs);

	buf = hstream_get_buf(hs, &hs->res);
	if (!buf) {
		TRACE_ERROR("waiting for output buffer", HS_EV_HSTRM_SEND, hs);
		hs->flags |= HS_ST_OUT_ALLOC;
		goto err;
	}

	htx = htx_from_buf(buf);
	sl = htx_add_stline(htx, HTX_BLK_RES_SL, flags, ist("HTTP/1.0"),
	                    ist("200"), IST_NULL);
	if (!sl)
		goto err;

	if (!htx_add_header(htx, ist("Cache-Control"), ist("no-cache")) ||
		!htx_add_header(htx, ist("Connection"), ist("close")) ||
		!htx_add_header(htx, ist("Content-type"), ist("text/plain"))) {
		TRACE_ERROR("could not add connection HTX header", HS_EV_HSTRM_SEND, hs);
		goto err;
	}

	if (!htx_add_endof(htx, HTX_BLK_EOH)) {
		TRACE_ERROR("could not add EOH HTX", HS_EV_HSTRM_SEND, hs);
		goto err;
	}

	if (!htx_add_data_atonce(htx, ist(HTTP_HELP))) {
		TRACE_ERROR("unable to add payload to HTX message", HS_EV_HSTRM_SEND, hs);
		goto err;
	}

	htx_set_eom(htx);
	hs->flags |= HS_ST_HTTP_EOM_SENT;
	htx_to_buf(htx, buf);
	sl->info.res.status = 200;
	ret = 1;
leave:
	TRACE_LEAVE(HS_EV_HSTRM_SEND, hs);
	return ret;
err:
	hs->flags |= HS_ST_CONN_ERROR;
	TRACE_DEVEL("leaving on error", HS_EV_HSTRM_SEND, hs);
	goto leave;
}

/* Build 100-continue HTX message.
 * Return 1 if succeeded, 0 if not.
 */
static int hstream_build_http_100_continue_resp(struct hstream *hs)
{
	int ret = 0;
	struct buffer *buf;
	struct htx *htx;
	unsigned int flags = HTX_SL_F_IS_RESP | HTX_SL_F_XFER_LEN;
	struct htx_sl *sl;

	TRACE_ENTER(HS_EV_HSTRM_SEND, hs);

	buf = hstream_get_buf(hs, &hs->res);
	if (!buf) {
		TRACE_STATE("waiting for output buffer", HS_EV_HSTRM_SEND, hs);
		hs->flags |= HS_ST_OUT_ALLOC;
		goto err;
	}

	htx = htx_from_buf(buf);
	sl = htx_add_stline(htx, HTX_BLK_RES_SL, flags, ist("HTTP/1.1"),
			    ist("100"), ist("continue"));
	if (!sl) {
		TRACE_ERROR("could not add HTX start line", HS_EV_HSTRM_SEND, hs);
		goto err;
	}

	if (!htx_add_endof(htx, HTX_BLK_EOH)) {
		TRACE_ERROR("could not add EOH HTX", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	htx_to_buf(htx, buf);
	sl->info.res.status = 100;
	ret = 1;
leave:
	TRACE_LEAVE(HS_EV_HSTRM_SEND, hs);
	return ret;
err:
	TRACE_DEVEL("leaving on error", HS_EV_HSTRM_SEND, hs);
	goto leave;
}

static size_t hstream_add_ff_data(struct hstream *hs, struct sedesc *sd, unsigned long long len)
{
	size_t ret;
	unsigned int offset;
	char *buffer;
	size_t buffer_len;
	int modulo;

	TRACE_ENTER(HS_EV_HSTRM_ADD_DATA, hs);
	b_add(sd->iobuf.buf, sd->iobuf.offset);

	if (hs->flags & HS_ST_OPT_RANDOM_RES) {
		buffer = random_resp;
		buffer_len = random_resp_len;
		modulo = random_resp_len;
	}
	else {
		buffer = common_response;
		buffer_len = sizeof(common_response);
		modulo = HS_COMMON_RESPONSE_LINE_SZ;
	}

	/* Stop at the end of a line if this is not the end of the response, so
	 * that the next data may be spliced.
	 */
	if (!(hs->flags & HS_ST_OPT_RANDOM_RES) && len < hs->to_write) {
		offset = (hs->body_added + len) % modulo;
		if (len > offset)
			len -= offset;
	}

	/* the pattern is repeated until there is no more room */
	ret = 0;
	while (ret < len) {
		size_t blk, done;

		offset = (hs->body_added + ret) % modulo;
		blk = MIN(len - ret, buffer_len - offset);
		done = b_putist(sd->iobuf.buf, ist2(buffer + offset, blk));
		ret += done;
		if (done < blk)
			break;
	}
	if (!ret)
		TRACE_STATE("unable to fast-forward payload", HS_EV_HSTRM_ADD_DATA, hs);

	b_sub(sd->iobuf.buf, sd->iobuf.offset);
	sd->iobuf.data += ret;
	hs->body_added += ret;
	TRACE_LEAVE(HS_EV_HSTRM_ADD_DATA, hs);
	return ret;
}

/* Add data to HTX response buffer from pre-built responses */
static size_t hstream_add_htx_data(struct hstream *hs, struct htx *htx, unsigned long long len)
{
	size_t ret;
	char *data_ptr;
	unsigned int offset;
	char *buffer;
	size_t buffer_len;
	int modulo;

	TRACE_ENTER(HS_EV_HSTRM_ADD_DATA, hs);

	if (hs->flags & HS_ST_OPT_CHUNK_RES) {
		buffer = common_chunk_resp;
		buffer_len = sizeof(common_chunk_resp);
		modulo = sizeof(common_chunk_resp);
	}
	else if (hs->flags & HS_ST_OPT_RANDOM_RES) {
		buffer = random_resp;
		buffer_len = random_resp_len;
		modulo = random_resp_len;
	}
	else {
		buffer = common_response;
		buffer_len = sizeof(common_response);
		modulo = HS_COMMON_RESPONSE_LINE_SZ;
	}

	offset = hs->body_added % modulo;
	data_ptr = buffer + offset;
	if (len > (unsigned long long)(buffer_len - offset))
		len = (unsigned long long)(buffer_len - offset);

	ret = htx_add_data(htx, ist2(data_ptr, len));
	if (!ret)
		TRACE_STATE("unable to add payload to HTX message", HS_EV_HSTRM_ADD_DATA, hs);
	hs->body_added += ret;
	TRACE_LEAVE(HS_EV_HSTRM_ADD_DATA, hs);
	return ret;
}

/* Returns the amount of payload to add now: all the remaining one, or at most
 * one piece with ?p=.
 */
static inline unsigned long long hstream_piece_len(const struct hstream *hs)
{
	if (hs->piece_size && hs->piece_size < hs->to_write)
		return hs->piece_size;
	return hs->to_write;
}

/* With ?p=, after a piece of payload was added, the next one is delayed by 0 to
 * 15 milliseconds as with httpterm.
 */
static inline void hstream_piece_added(struct hstream *hs)
{
	unsigned int pause;

	if (!hs->piece_size || !hs->to_write)
		return;
	pause = statistical_prng() >> 28;
	if (pause)
		hs->next_piece = tick_add(now_ms, MS_TO_TICKS(pause));
}

/* Build the HTTP response with eventually some BODY data depending on ->to_write
 * value. Return 1 if succeeded, 0 if not.
 */
static int hstream_build_http_resp(struct hstream *hs)
{
	int ret = 0;
	struct buffer *buf;
	struct htx *htx;
	unsigned int flags = HTX_SL_F_IS_RESP | HTX_SL_F_XFER_LEN | ((!(hs->flags & HS_ST_OPT_CHUNK_RES) && hs->adv_len) ?  HTX_SL_F_CLEN : 0);
	struct htx_sl *sl;
	ullong wait_us;
	char *end;

	TRACE_ENTER(HS_EV_HSTRM_RESP, hs);

	chunk_reset(&trash);
	end = ultoa_o(hs->req_code, trash.area, trash.size);
	if (!end)
		goto err;

	buf = hstream_get_buf(hs, &hs->res);
	if (!buf) {
		TRACE_ERROR("could not allocate response buffer", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	htx = htx_from_buf(buf);
	sl = htx_add_stline(htx, HTX_BLK_RES_SL, flags,
	                    !(hs->ka & 4) ? ist("HTTP/1.0") : ist("HTTP/1.1"),
	                    ist2(trash.area, end - trash.area), IST_NULL);
	if (!sl) {
		TRACE_ERROR("could not add HTX start line", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if ((hs->ka & 5) == 1) {
		// HTTP/1.0 + KA
		if (!htx_add_header(htx, ist("Connection"), ist("keep-alive"))) {
			TRACE_ERROR("could not add connection HTX header", HS_EV_HSTRM_RESP, hs);
			goto err;
		}
	}
	else if ((hs->ka & 5) == 4) {
		// HTTP/1.1 + close
		if (!htx_add_header(htx, ist("Connection"), ist("close"))) {
			TRACE_ERROR("could not add connection HTX header", HS_EV_HSTRM_RESP, hs);
			goto err;
		}
	}

	/* ?b=: <0 announces the real length, 0 none, and >0 this value, even
	 * if it is wrong.
	 */
	if (!(hs->flags & HS_ST_OPT_CHUNK_RES) && hs->adv_len) {
		char *end = ultoa_o((hs->adv_len > 0) ? hs->adv_len : hs->req_size, trash.area, trash.size);
		if (!htx_add_header(htx, ist("Content-Length"), ist2(trash.area, end - trash.area))) {
			TRACE_ERROR("could not add content-length HTX header", HS_EV_HSTRM_RESP, hs);
			goto err;
		}
	}

	if ((hs->flags & HS_ST_OPT_NO_CACHE) && !htx_add_header(htx, ist("Cache-control"), ist("no-cache"))) {
		TRACE_ERROR("could not add cache-control HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (hs->flags & HS_ST_OPT_ETAG) {
		chunk_reset(&trash);
		if (!chunk_appendf(&trash, "\"%llx\"", hs->etag)) {
			TRACE_ERROR("could not build etag HTX header", HS_EV_HSTRM_RESP, hs);
			goto err;
		}

		if (!htx_add_header(htx, ist("ETag"), ist2(trash.area, trash.data))) {
			TRACE_ERROR("could not add etag HTX header", HS_EV_HSTRM_RESP, hs);
			goto err;
		}
	}

	/* no X-req and X-rsp headers with ?v=0 */
	if (hs->flags & HS_ST_OPT_NO_VERBOSE)
		goto end_of_headers;

	/* time from the stream creation to the end of the request, in
	 * microseconds, or -1 if the request was not fully received yet
	 * (e.g. its body is drained after the response with ?A=1).
	 */
	chunk_reset(&trash);
	if (!chunk_strcat(&trash, "time=")) {
		TRACE_ERROR("could not build x-req HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (hs->flags & HS_ST_HTTP_EOM_RCVD) {
		end = ulltoa((hs->req_eom_ns - hs->accept_ns) / 1000,
		             trash.area + trash.data, trash.size - trash.data);
		if (!end)
			goto err;

		trash.data = end - trash.area;
	}
	else if (!chunk_strcat(&trash, "-1")) {
		TRACE_ERROR("could not build x-req HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (!chunk_strcat(&trash, " us")) {
		TRACE_ERROR("could not build x-req HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (!htx_add_header(htx, ist("X-req"), ist2(trash.area, trash.data))) {
		TRACE_ERROR("could not add x-req HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	/* the id is the node name, the host name by default, so that the
	 * instance which responded may be identified.
	 */
	chunk_reset(&trash);
	if (!chunk_strcat(&trash, "id=") ||
	    !chunk_strcat(&trash, node) ||
	    !chunk_strcat(&trash, ", code=")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	end = ultoa_o(hs->req_code, trash.area + trash.data, trash.size - trash.data);
	if (!end)
		goto err;

	trash.data = end - trash.area;
	if (!chunk_strcat(&trash, ((hs->flags & HS_ST_OPT_NO_CACHE) ? ", cache=0," : ", cache=1,"))) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
	    goto err;
	}

	if ((hs->flags & HS_ST_OPT_CHUNK_RES) && !chunk_strcat(&trash, " chunked,")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
	    goto err;
	}

	if (!chunk_strcat(&trash, " size=")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
	    goto err;
	}

	end = ultoa_o(hs->req_size, trash.area + trash.data, trash.size - trash.data);
	if (!end)
		goto err;

	trash.data = end - trash.area;
	/* the delay requested with ?t= followed by the one really spent
	 * waiting, both in microseconds.
	 */
	if (!chunk_strcat(&trash, ", time=")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	wait_us = 0;
	if (tick_isset(hs->res_wait))
		wait_us = (ullong)TICKS_TO_MS(hs->res_wait) * 1000;
	end = ulltoa(wait_us, trash.area + trash.data, trash.size - trash.data);
	if (!end)
		goto err;

	trash.data = end - trash.area;
	if (!chunk_strcat(&trash, " us (")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	wait_us = 0;
	if (tick_isset(hs->res_time))
		wait_us = (now_ns - hs->wait_ns) / 1000;
	end = ulltoa(wait_us, trash.area + trash.data, trash.size - trash.data);
	if (!end)
		goto err;

	trash.data = end - trash.area;
	if (!chunk_strcat(&trash, " real)")) {
		TRACE_ERROR("could not build x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (!htx_add_header(htx, ist("X-rsp"), ist2(trash.area, trash.data))) {
		TRACE_ERROR("could not add x-rsp HTX header", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

 end_of_headers:
	if (!htx_add_endof(htx, HTX_BLK_EOH)) {
		TRACE_ERROR("could not add EOH HTX", HS_EV_HSTRM_RESP, hs);
		goto err;
	}

	if (hs->to_write > 0) {
		hs->to_write -= hstream_add_htx_data(hs, htx, hstream_piece_len(hs));
		hstream_piece_added(hs);
	}
	if (hs->to_write <= 0 && !(hs->flags & HS_ST_OPT_ABORT)) {
		htx_set_eom(htx);
		hs->flags |= HS_ST_HTTP_EOM_SENT;
	}
	htx_to_buf(htx, buf);

	sl->info.res.status = hs->req_code;
	ret = 1;
 leave:
	TRACE_LEAVE(HS_EV_HSTRM_RESP, hs);
	return ret;
 err:
	TRACE_DEVEL("leaving on error", HS_EV_HSTRM_RESP, hs);
	goto leave;
}


/* Returns the time <wait> in milliseconds spread following the distribution
 * <dist> set by the "d" argument, <wait> being its mean: 1 for exponential,
 * 2 for lognormal, rounded to the nearest millisecond. Any other value
 * returns <wait> unchanged.
 */
static int hstream_spread_wait(int wait, long dist)
{
	const unsigned short *tab;
	ullong ret;

	switch (dist) {
	case 1:
		tab = hs_exp_tab;
		break;
	case 2:
		tab = hs_lognormal_tab;
		break;
	default:
		return wait;
	}

	ret = ((ullong)wait * tab[statistical_prng() >> 24] + 512) >> 10;
	if (ret > INT_MAX)
		ret = INT_MAX;
	return ret;
}

/* Highest weight of an entry of the "W" list. The sum of the weights is
 * checked in hstream_weighted_pick() so that a 32-bit random value times it
 * fits in 64 bits.
 */
#define HS_MAX_WEIGHT 1000000

/* Reads an unsigned value followed by an optional k, m or g multiplier at
 * <*q>, without going past <end>, and moves <*q> after it. parse_size_ull()
 * provides the overflow checks. Returns 1 if a value was read, 0 if not.
 */
static int hstream_read_uint(const char **q, const char *end, ullong *value)
{
	char buf[24];
	const char *p = *q;
	size_t len;

	while (p < end && ((*p >= '0' && *p <= '9') ||
	                   *p == 'k' || *p == 'K' || *p == 'm' || *p == 'M' ||
	                   *p == 'g' || *p == 'G'))
		p++;

	len = p - *q;
	if (!len || len >= sizeof(buf))
		return 0;

	memcpy(buf, *q, len);
	buf[len] = '\0';
	if (parse_size_ull(buf, value))
		return 0;

	*q = p;
	return 1;
}

/* Reads one "<value>:<weight>" pair of a weighted list ("W", "Q") at <*q>
 * without going past <end>, and moves <*q> after it and after the ':' which
 * follows, if any. The weight is capped to HS_MAX_WEIGHT. Returns 1 if a pair
 * was read, 0 if not.
 */
static int hstream_read_wpair(const char **q, const char *end, ullong *value, ullong *weight)
{
	if (!hstream_read_uint(q, end, value) || *q >= end || **q != ':')
		return 0;

	(*q)++;

	if (!hstream_read_uint(q, end, weight))
		return 0;

	if (*weight > HS_MAX_WEIGHT)
		*weight = HS_MAX_WEIGHT;

	if (*q < end && **q == ':')
		(*q)++;

	return 1;
}

/* Skips the rest of the argument starting at <q>, up to the next delimiter or
 * <end>, so that a malformed list does not prevent later arguments from being
 * parsed.
 */
static const char *hstream_skip_arg(const char *q, const char *end)
{
	while (q < end && *q != '&' && *q != ';' && *q != '/' &&
	       *q != '?' && *q != ',' && *q != ' ')
		q++;

	return q;
}

/* Picks a value from the weighted list <p> ("W", "Q") made of
 * "<value>:<weight>" pairs separated by ':', ending at <end> or at the first
 * character which does not belong to it. Each value is chosen with a
 * probability proportional to its weight. <*stop> is set after the list.
 * Returns the value capped to INT_MAX, or -1 if the list is empty or all its
 * weights are 0.
 */
static long hstream_weighted_pick(const char *p, const char *end, const char **stop)
{
	const char *q;
	ullong total = 0, acc = 0, draw, value, weight;

	/* first pass: sum the weights and find the end of the list */
	q = p;
	while (hstream_read_wpair(&q, end, &value, &weight))
		total += weight;

	*stop = hstream_skip_arg(q, end);
	if (!total || total > UINT32_MAX)
		return -1;

	/* second pass: pick the value whose share of the weights holds the draw */
	draw = ((ullong)statistical_prng() * total) >> 32;
	q = p;
	while (hstream_read_wpair(&q, end, &value, &weight)) {
		acc += weight;
		if (draw < acc)
			return (value > INT_MAX) ? INT_MAX : value;
	}

	return -1;
}

/* Parse <hs> haterm stream <uri> URI. This has as side effect to initialize
 * some <hs> members.
 */
static void hstream_parse_uri(struct ist uri, struct hstream *hs)
{
	char *next = NULL, *arg;
	char *p = istptr(uri);
	char *end = p + istlen(uri);
	long result, mult;
	long slow_wait = 0, slow_share = 0, dist = 0, etag_seed = 0, load_us = 0;
	long close_share = 0, abort_share = -1;
	long long abort_at = -1;
	int abort_conn = 0;
	int use_rand;

	/* we'll check for the following URIs :
	 * /?{s=<size>|r=<resp>|t=<time>|c=<cache>}[&{...}]
	 * /? or /?h to get the help page.
	 * The arguments start after the first '?', the next ones are
	 * delimiters like '&'.
	 */
	while (p < end) {
		if (*p++ == '?') {
			next = p;
			break;
		}
	}

	if (next) {
		arg = next;
		if (next == end || *next == ' ' || *next == 'h') {
			/* request for help */
			hs->flags |= HS_ST_HTTP_HELP;
			return;
		}

		while (arg + 2 <= end && arg[1] == '=') {
			use_rand = 0;
			next = NULL;
			result = strtol(arg + 2, &next, 0);
			if (next > arg + 2 || *arg == 'W' || *arg == 'Q') {
				mult = 0;
				do {
					if (*next == 'k' || *next == 'K')
						mult += 10;
					else if (*next == 'm' || *next == 'M')
						mult += 20;
					else if (*next == 'g' || *next == 'G')
						mult += 30;
					else if (*next == 'r' || *next == 'R')
						use_rand=1;
					else
						break;
					next++;
				} while (*next);

				if (mult > 30)
					mult = 30;

				if (use_rand)
					result = ((long long)statistical_prng() * result) / 0xFFFFFFFFU;

				switch (*arg) {
				case 's':
					if (hs->req_meth != HTTP_METH_HEAD)
						hs->req_size = (long long)result << mult;
					break;
				case 'r':
					hs->req_code = result << mult;
					break;
				case 't':
					hs->res_wait = MS_TO_TICKS(result << mult);
					break;
				case 'T':
					slow_wait = result << mult;
					break;
				case 'X':
					slow_share = result << mult;
					break;
				case 'd':
					dist = result << mult;
					break;
				case 'c':
					if (result < 1)
						hs->flags |= HS_ST_OPT_NO_CACHE;
					else
						hs->flags &= ~HS_ST_OPT_NO_CACHE;
					break;
				case 'A':
					if (result > 0)
						hs->flags |= HS_ST_OPT_REQ_AFTER_RES;
					else
						hs->flags &= ~HS_ST_OPT_REQ_AFTER_RES;
					break;
				case 'C':
					hs->ka = (hs->ka & 4) | 2 | !result;  // forced OFF
					break;
				case 'K':
					hs->ka = (hs->ka & 4) | 2 | !!result; // forced ON
					break;
				case 'k':
					if (result > 0)
						hs->flags |= HS_ST_OPT_CHUNK_RES;
					else
						hs->flags &= ~HS_ST_OPT_CHUNK_RES;
					break;
				case 'S':
					if (result < 1)
						hs->flags |= HS_ST_OPT_NO_SPLICING;
					else
						hs->flags &= ~HS_ST_OPT_NO_SPLICING;
					break;
				case 'R':
					if (result > 0)
						hs->flags |= HS_ST_OPT_RANDOM_RES;
					else
						hs->flags &= ~HS_ST_OPT_RANDOM_RES;
					break;
				case 'e':
					etag_seed = result << mult;
					if (etag_seed > 0)
						hs->flags |= HS_ST_OPT_ETAG;
					else
						hs->flags &= ~HS_ST_OPT_ETAG;
					break;
				case 'v':
					if (result < 1)
						hs->flags |= HS_ST_OPT_NO_VERBOSE;
					else
						hs->flags &= ~HS_ST_OPT_NO_VERBOSE;
					break;
				case 'B':
					hs->req_maxbody = (long long)result << mult;
					break;
				case 'W': {
					const char *stop;
					long ms = hstream_weighted_pick(arg + 2, end, &stop);

					if (ms >= 0)
						hs->res_wait = MS_TO_TICKS(ms);
					next = (char *)stop;
					break;
				}
				case 'l':
					load_us = result << mult;
					break;
				case 'Q': {
					const char *stop;
					long code = hstream_weighted_pick(arg + 2, end, &stop);

					if (code >= 0)
						hs->req_code = code;
					next = (char *)stop;
					break;
				}
				case 'Y':
					close_share = result << mult;
					break;
				case 'a':
					abort_at = (long long)((ullong)result * (1ULL << mult));
					break;
				case 'F':
					abort_share = (result > 0) ? (result << mult) : 0;
					break;
				case 'G':
					abort_conn = (result > 0);
					break;
				case 'p':
					if (result <= 0)
						hs->piece_size = 0;
					else if ((ullong)result > (UINT_MAX >> mult))
						hs->piece_size = UINT_MAX;
					else
						hs->piece_size = (unsigned int)result << mult;
					break;
				case 'P':
					result <<= mult;
					hs->pause_after = (result > 0 && result < INT_MAX) ? result : 0;
					break;
				case 'b':
					hs->adv_len = (long long)((ullong)result * (1ULL << mult));
					break;
				}
				arg = next;
			}

			if (*arg == '&' || *arg == ';' || *arg == '/' || *arg == '?' || *arg == ',')
				arg++;
			else
				break;
		}
	}

	/* <slow_share> requests out of 1000 wait <slow_wait> milliseconds
	 * instead of the time set by "t".
	 */
	if (slow_share > 0) {
		if (statistical_prng_range(1000) < slow_share)
			hs->res_wait = MS_TO_TICKS(slow_wait);
	}

	/* <close_share> responses out of 1000 force the close of the connection,
	 * as "C=1" does. This only applies to HTTP/1.
	 */
	if (close_share > 0 && statistical_prng_range(1000) < close_share)
		hs->ka = (hs->ka & 4) | 2;

	/* <load_us> microseconds more for each other haterm stream in progress,
	 * to behave like a server which slows down under load.
	 */
	if (load_us > 0) {
		ullong ms = tick_isset(hs->res_wait) ? TICKS_TO_MS(hs->res_wait) : 0;
		unsigned int others = HA_ATOMIC_LOAD(&hs_active_streams) - 1;

		ms += ((ullong)load_us * others + 500) / 1000;
		if (ms > INT_MAX)
			ms = INT_MAX;
		hs->res_wait = MS_TO_TICKS(ms);
	}

	/* the chosen time may then be spread following a distribution */
	if (hs->res_wait > 0)
		hs->res_wait = MS_TO_TICKS(hstream_spread_wait(TICKS_TO_MS(hs->res_wait), dist));

	/* the same URI with the same seed always gets the same ETag */
	if (hs->flags & HS_ST_OPT_ETAG)
		hs->etag = XXH3(istptr(uri), istlen(uri), etag_seed);

	hs->to_write = hs->req_size;

	/* abort the response after <abort_at> bytes of payload if this point is
	 * inside the payload, for all the responses or for <abort_share> out of
	 * 1000 of them.
	 */
	if (abort_at >= 0 && abort_at < hs->req_size &&
	    (abort_share < 0 || statistical_prng_range(1000) < abort_share)) {
		hs->flags |= HS_ST_OPT_ABORT;
		if (abort_conn)
			hs->flags |= HS_ST_OPT_ABORT_CONN;
		hs->to_write = abort_at;
	}
}

/* Prepare start line and headers response and push them to HTX.
 * Return 1 if succeeded, 0 if not.
 */
static inline int hstream_sl_hdrs_htx_buf_snd(struct hstream *hs,
                                              struct connection *conn)
{
	int ret = 0;

	if ((hs->flags & HS_ST_HTTP_RESP_SL_SENT))
		return 1;

	if (hs->flags & HS_ST_HTTP_HELP) {
		if (!hstream_build_http_help_resp(hs))
			goto out;
		hstream_count_rsp(hs, 200);
	}
	else {
		if (!hstream_build_http_resp(hs))
			goto out;
		hstream_count_rsp(hs, hs->req_code);
	}

	hstream_htx_buf_snd(conn, hs);
	hs->flags |= HS_ST_HTTP_RESP_SL_SENT;
	ret = 1;
 out:
	return ret;
}

/* Send an error to the client, if possible */
static inline void hstream_send_error(struct hstream *hs, struct connection *conn, struct buffer *errmsg)
{
	/* Do nothing is the response headers were already sent */
	if (hs->flags & HS_ST_HTTP_RESP_SL_SENT)
		return;

	if (!hstream_get_buf(hs, &hs->res)) {
		TRACE_ERROR("could not allocate response buffer", HS_EV_HSTRM_RESP, hs);
		return;
	}

	b_set_data(&hs->res, b_data(errmsg));
	memcpy(b_orig(&hs->res), b_head(errmsg), b_data(errmsg));
	hstream_htx_buf_snd(conn, hs);
}

/* Must be called before sending to determine if the body request must be
 * drained asap before sending. Return 1 if this is the case, 0 if not.
 * This is the case by default before sending the response except if
 * the contrary has been asked with flag HS_ST_OPT_REQ_AFTER_RES.
 * Return 1 if there is not error and the request was not fully drained
 * (HS_ST_HTTP_EOM_RCVD flag not set) and if it must not be drained after
 * having sent the response (HS_ST_OPT_REQ_AFTER_RES not set) or the response
 * was sent (HS_ST_HTTP_EOM_SENT flag set)
 */
static inline int hstream_must_drain(struct hstream *hs)
{
	int ret;

	TRACE_ENTER(HS_EV_PROCESS_HSTRM, hs);
	ret = !(hs->flags & HS_ST_CONN_ERROR) && !(hs->flags & HS_ST_HTTP_EOM_RCVD) &&
		(!(hs->flags & HS_ST_OPT_REQ_AFTER_RES) || (hs->flags & HS_ST_HTTP_EOM_SENT));
	TRACE_LEAVE(HS_EV_PROCESS_HSTRM, hs);

	return ret;
}

/* Returns 1 if the response may be fast-forwarded. A response whose length is
 * not announced (?b=0) may not: the H1 mux then uses chunked encoding and
 * needs the EOM from HTX to emit the last chunk.
 */
static inline int hstream_is_fastfwd_supported(struct hstream *hs)
{
	return (!(global.tune.no_zero_copy_fwd & NO_ZERO_COPY_FWD) &&
		sc_ep_test(hs->sc, SE_FL_MAY_FASTFWD_CONS) &&
		!(hs->sc->sedesc->iobuf.flags & IOBUF_FL_NO_FF) &&
		!(hs->flags & HS_ST_OPT_CHUNK_RES) && !hs->piece_size &&
		hs->adv_len && hs->to_write);
}

/* Returns 1 if the response must now be aborted (?a=): its headers and the
 * <abort_at> bytes of payload were all passed to the mux. 0 if not.
 */
static inline int hstream_must_abort(struct hstream *hs)
{
	return ((hs->flags & (HS_ST_OPT_ABORT|HS_ST_HTTP_RESP_SL_SENT)) == (HS_ST_OPT_ABORT|HS_ST_HTTP_RESP_SL_SENT) &&
	        !hs->to_write && htx_is_empty(htxbuf(&hs->res)) && !se_have_ff_data(hs->sc->sedesc));
}

/* Returns 1 once the pause set by ?P= after a complete response has elapsed,
 * or if there is none, 0 if not. The pause starts on the first call.
 */
static inline int hstream_pause_done(struct hstream *hs)
{
	if (!hs->pause_after)
		return 1;
	if (!tick_isset(hs->pause_exp))
		hs->pause_exp = tick_add(now_ms, MS_TO_TICKS(hs->pause_after));
	return tick_is_expired(hs->pause_exp, now_ms);
}

/* haterm stream processing task */
static struct task *process_hstream(struct task *t, void *context, unsigned int state)
{
	struct hstream *hs = context;
	struct ist uri;
	struct connection *conn = __sc_conn(hs->sc);
	int rcvd;

	TRACE_ENTER(HS_EV_PROCESS_HSTRM, hs);

	if (unlikely(hs->flags & HS_ST_CONN_ERROR ||
	             !conn || conn->flags & CO_FL_ERROR || sc_ep_test(hs->sc, SE_FL_ERROR))) {
		TRACE_ERROR("connection error", HS_EV_PROCESS_HSTRM, hs);
		hs->flags |= HS_ST_CONN_ERROR;
		goto out;
	}

	if (tick_isset(hs->res_time) && !tick_is_expired(hs->res_time, now_ms)) {
		TRACE_STATE("waiting before responding", HS_EV_HSTRM_IO_CB, hs);
		goto leave;
	}
	if (state & TASK_WOKEN_TIMER) {
		int exp = (tick_isset(sc_ep_lra(hs->sc)) ? tick_add_ifset(sc_ep_lra(hs->sc), hs->sc->ioto) : TICK_ETERNITY);

		if (tick_is_expired(exp, now_ms)) {
			TRACE_ERROR("connection timed out", HS_EV_PROCESS_HSTRM, hs);
			hs->flags |= HS_ST_CONN_ERROR;
			if (!(hs->flags & HS_ST_HTTP_RESP_SL_SENT))
				hstream_count_rsp(hs, 408);
			hstream_send_error(hs, conn, &http_err_chunks[HTTP_ERR_408]);
			goto out;
		}
	}

	if (!(hs->flags & HS_ST_HTTP_GOT_HDRS)) {
		struct htx *htx = htx_from_buf(&hs->req);
		struct htx_sl *sl = http_get_stline(htx);
		struct http_hdr_ctx expect;

		/* we're starting to work with this endpoint, let's flag it */
		if (unlikely(!sc_ep_test(hs->sc, SE_FL_APP_STARTED)))
			sc_ep_set(hs->sc, SE_FL_APP_STARTED);

		if (sl->flags & HTX_SL_F_VER_11)
			hs->ka = 5;

		hs->req_meth = sl->info.req.meth;
		hs->flags |= HS_ST_HTTP_GOT_HDRS;
		uri = htx_sl_req_uri(http_get_stline(htx));
		hstream_parse_uri(uri, hs);

		/* the HTTP version is taken from "HTTP/x.y" as the analysers do */
		hstream_count_req(hs, (HTX_SL_REQ_VLEN(sl) == 8) ? HTX_SL_REQ_VPTR(sl)[5] - '0' : 0);
		hstream_count_bytes_in(hs, htx->data);

		expect.blk = NULL;
		if (http_find_header(htx, ist("expect"), &expect, 0)) {
			hs->flags |= HS_ST_HTTP_EXPECT;
			if (hstream_build_http_100_continue_resp(hs))
				hstream_htx_buf_snd(conn, hs);
		}

		if (!htx_expect_more(htxbuf(&hs->req))) {
			/* The request body has always been fully received */
			TRACE_STATE("no more expected data", HS_EV_HSTRM_RESP, hs);
			hs->flags |= HS_ST_HTTP_EOM_RCVD;
			hs->req_eom_ns = now_ns;
		}
		else
			hstream_check_maxbody(hs, htx);

		if (hstream_must_drain(hs)) {
			/* The request must be drained before sending the response (HS_ST_OPT_REQ_AFTER_RES not set).
			 * The body will be drained upon next wakeup.
			 */
			TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
			task_wakeup(hs->task, TASK_WOKEN_IO);
			goto out;
		}

		if (tick_isset(hs->res_wait)) {
			TRACE_STATE("task scheduled", HS_EV_HSTRM_IO_CB, hs);
			hs->res_time = tick_add(now_ms, hs->res_wait);
			hs->wait_ns = now_ns;
			task_schedule(t, hs->res_time);
			goto leave;
		}

		/* HTX send the start line and headers if not already sent */
		if (!hstream_sl_hdrs_htx_buf_snd(hs, conn))
			goto err;
	}
	else {
		struct buffer *buf;
		struct htx *htx;
		int ret = 0;

		/* HTX RX part */
		if (hstream_must_drain(hs)) {
			rcvd = hstream_htx_buf_rcv(conn, hs);
			if (rcvd != 1) {
				if (rcvd == 2) {
					if (!(hs->flags & HS_ST_HTTP_RESP_SL_SENT))
						hstream_count_rsp(hs, 400);
					hstream_send_error(hs, conn, &http_err_chunks[HTTP_ERR_400]);
				}
				TRACE_STATE("waiting for more data or error", HS_EV_HSTRM_RESP, hs);
				goto out;
			}
		}

		if (tick_isset(hs->res_wait) && !tick_isset(hs->res_time)) {
			TRACE_STATE("task scheduled", HS_EV_HSTRM_IO_CB, hs);
			hs->res_time = tick_add(now_ms, hs->res_wait);
			hs->wait_ns = now_ns;
			task_schedule(t, hs->res_time);
			goto leave;
		}

		/* HTX send the start line and headers if not already sent */
		if (!hstream_sl_hdrs_htx_buf_snd(hs, conn))
			goto err;

		/* TX part */
		if (hstream_is_fastfwd_supported(hs) || se_have_ff_data(hs->sc->sedesc)) {
			if (!htx_is_empty(htxbuf(&hs->res)))
				goto flush_res_buf;
			ret = hstream_ff_snd(conn, hs);
			if (ret >= 0)
				goto send_done;
			/* fallback to regular send */
		}

		if ((hs->flags & HS_ST_HTTP_EOM_SENT) && htx_is_empty(htxbuf(&hs->res)))
			goto out;

		/* ?p=: wait before adding the next piece of payload */
		if (tick_isset(hs->next_piece)) {
			if (!tick_is_expired(hs->next_piece, now_ms)) {
				if (!htx_is_empty(htxbuf(&hs->res)))
					goto flush_res_buf;
				task_schedule(t, hs->next_piece);
				goto leave;
			}
			hs->next_piece = TICK_ETERNITY;
		}

		buf = hstream_get_buf(hs, &hs->res);
		if (!buf) {
			TRACE_ERROR("could not allocate response buffer", HS_EV_HSTRM_RESP, hs);
			goto err;
		}

		htx = htx_from_buf(buf);
		if (hs->to_write > 0) {
			hs->to_write -= hstream_add_htx_data(hs, htx, hstream_piece_len(hs));
			hstream_piece_added(hs);
		}
		if (hs->to_write <= 0 && !(hs->flags & HS_ST_OPT_ABORT)) {
			htx_set_eom(htx);
			hs->flags |= HS_ST_HTTP_EOM_SENT;
		}
		htx_to_buf(htx, &hs->res);

 flush_res_buf:
		hstream_htx_buf_snd(conn, hs);
	}

 send_done:
	if ((hs->flags & (HS_ST_HTTP_EOM_SENT|HS_ST_HTTP_EOM_RCVD|HS_ST_OPT_REQ_AFTER_RES)) == (HS_ST_HTTP_EOM_SENT|HS_ST_OPT_REQ_AFTER_RES)) {
		/* Response sending has just completed. The body will be drained upon
		 * next wakeup.
		 */
		TRACE_STATE("waking up task", HS_EV_HSTRM_IO_CB, hs);
		task_wakeup(hs->task, TASK_WOKEN_IO);
		goto out;
	}

 out:
	if (hs->flags & HS_ST_CONN_ERROR ||
	    ((hs->flags & (HS_ST_HTTP_EOM_SENT|HS_ST_HTTP_EOM_RCVD)) == (HS_ST_HTTP_EOM_SENT|HS_ST_HTTP_EOM_RCVD) &&
	     htx_is_empty(htxbuf(&hs->res)) && !se_have_ff_data(hs->sc->sedesc) &&
	     hstream_pause_done(hs)) ||
	    hstream_must_abort(hs)) {
		if (hstream_must_abort(hs)) {
			/* the muxes turn this into a close for HTTP/1, a
			 * RST_STREAM for HTTP/2 and a RESET_STREAM for HTTP/3,
			 * or into the end of the whole connection with ?G=1.
			 */
			TRACE_STATE("aborting the response", HS_EV_HSTRM_SEND, hs);
			if (hs->flags & HS_ST_OPT_ABORT_CONN)
				se_fl_set(hs->sc->sedesc, SE_FL_KILL_CONN);
		}
		TRACE_DEVEL("shutting down stream", HS_EV_HSTRM_SEND, hs);
		se_shutdown(hs->sc->sedesc,SE_SHW_SILENT|SE_SHW_NORMAL);

		TRACE_STATE("releasing hstream", HS_EV_PROCESS_HSTRM, hs);
		hstream_free(hs);
		hs = NULL;
		task_destroy(t);
		t = NULL;
	}
	else {
		t->expire = (tick_is_expired(t->expire, now_ms) ? TICK_ETERNITY : t->expire);
		if (!(hs->flags & HS_ST_HTTP_EOM_RCVD)) {
			int exp = (tick_isset(sc_ep_lra(hs->sc)) ? tick_add_ifset(sc_ep_lra(hs->sc), hs->sc->ioto) : TICK_ETERNITY);

			t->expire = tick_first(t->expire, exp);
		}
		/* wake up at the end of the pause set by ?P= */
		t->expire = tick_first(t->expire, hs->pause_exp);
	}

 leave:
	TRACE_LEAVE(HS_EV_PROCESS_HSTRM, hs);
	return t;
 err:
	TRACE_DEVEL("leaving on error", HS_EV_PROCESS_HSTRM);
	goto leave;
}

/* Allocate an haterm stream as this is done for classical haproxy streams.
 * This function is called as proxy callback from muxes.
 * Return the haterm stream object on success, NULL if not.
 */
void *hstream_new(struct session *sess, struct stconn *sc, struct buffer *input)
{
	struct hstream *hs = NULL;
	struct task *t = NULL;

	TRACE_ENTER(HS_EV_HSTRM_NEW);

	if (unlikely((hs = pool_alloc(pool_head_hstream)) == NULL)) {
		TRACE_ERROR("stream allocation failure", HS_EV_HSTRM_NEW);
		goto err;
	}

	if ((t = task_new_here()) == NULL) {
		TRACE_ERROR("task allocation failure", HS_EV_HSTRM_NEW, hs);
		goto err;
	}

	hs->obj_type = OBJ_TYPE_HATERM;
	hs->sess = sess;
	hs->sc = sc;
	hs->sc->ioto = sess->fe->timeout.client;
	hs->task = t;
	hs->req = BUF_NULL;
	hs->res = BUF_NULL;
	hs->to_write = 0;

	LIST_INIT(&hs->buf_wait.list);
	hs->flags = 0;

	hs->ka = 0;
	hs->req_size = 0;
	hs->req_code = 200;
	hs->res_wait = TICK_ETERNITY;
	hs->res_time = TICK_ETERNITY;
	hs->req_meth = HTTP_METH_OTHER;
	hs->accept_ns = now_ns;
	hs->req_eom_ns = 0;
	hs->wait_ns = 0;
	hs->etag = 0;
	hs->req_maxbody = -1;
	hs->body_rcvd = 0;
	hs->body_added = 0;
	hs->piece_size = 0;
	hs->next_piece = TICK_ETERNITY;
	hs->pause_after = 0;
	hs->pause_exp = TICK_ETERNITY;
	hs->adv_len = -1;

	if (sc_conn(sc)) {
		const struct mux_ops *mux = sc_mux_ops(sc);
		if (mux && !(mux->flags & MX_FL_HTX)) {
			TRACE_ERROR("mux without HTX not supported",
			            HS_EV_HSTRM_NEW, hs);
			goto err;
		}
	}

	if (sc_attach_hstream(hs->sc, hs) < 0) {
		TRACE_ERROR("could not attach to stream connector",
		            HS_EV_HSTRM_NEW, hs);
		goto err;
	}

	TRACE_PRINTF(TRACE_LEVEL_PROTO, HS_EV_HSTRM_NEW, hs, 0, 0, 0,
	             "stream initialized @%p", hs);
	hs->res = BUF_NULL;
	/* Xfer the input buffer */
	if (!b_is_null(input)) {
		hs->req = *input;
		*input = BUF_NULL;
	}

	t->process = process_hstream;
	t->context = hs;
	t->expire = TICK_ETERNITY;
	_HA_ATOMIC_INC(&hs_active_streams);
	task_wakeup(hs->task, TASK_WOKEN_INIT);

	TRACE_LEAVE(HS_EV_HSTRM_NEW, hs);
	return hs;

 err:
	task_destroy(t);
	pool_free(pool_head_hstream, hs);
	TRACE_DEVEL("leaving on error", HS_EV_HSTRM_NEW);
	return NULL;
}

/* Fill the <len> bytes of <buf> with lines of the common response. */
static void hstream_fill_response(char *buf, size_t len)
{
	size_t i;

	for (i = 0; i < len; i++) {
		if (i % HS_COMMON_RESPONSE_LINE_SZ == HS_COMMON_RESPONSE_LINE_SZ - 1)
			buf[i] = '\n';
		else if (i % 10 == 0)
			buf[i] = '.';
		else
			buf[i] = '0' + i % 10;
	}
}

/* Initialize the node name reported in the X-rsp header. */
static void haterm_init_node(void)
{
	node = global.node ? global.node : "dummy";
}
INITCALL0(STG_INIT_2, haterm_init_node);

/* Build the response buffers.
 * Return 1 if succeeded, -1 if failed.
 */
static int hstream_build_responses(void)
{
	int i;

	hstream_fill_response(common_response, sizeof(common_response));

	/* original haterm chunk mode responses are made of 1-byte chunks
	 * but the haproxy muxes do not support this. At this time
	 * these responses are handled the same way as for common
	 * responses with a pre-built buffer.
	 */
	for (i = 0; i < sizeof(common_chunk_resp); i++)
		common_chunk_resp[i] = '1';

	random_resp = malloc(random_resp_len);
	if (!random_resp) {
		ha_alert("not enough memory...\n");
		return -1;
	}

	for (i = 0; i < random_resp_len; i++)
		random_resp[i] = ha_random32() >> 16;

	return 1;
}

#if defined(USE_LINUX_SPLICE)
/* The master pipe is taken from the pool of pipes on first use: the pool
 * limits are only set when the threads start, which is after the per-thread
 * initialisation. It is filled with the response pattern, which is copied into
 * the per-stream pipes with tee().
 */
static THREAD_LOCAL int master_pipe_failed;

static void hstream_setup_master_pipe(void)
{
	struct pipe *p;
	unsigned int pipesize = 65536;
	char *data;
	int total, ret;

	if (master_pipe || master_pipe_failed)
		return;
	if (!(global.tune.options & GTUNE_USE_SPLICE) || !global.maxpipes)
		return;

	p = get_pipe();
	if (!p)
		return;

	if (global.tune.pipesize)
		pipesize = global.tune.pipesize;

#ifdef F_SETPIPE_SZ
	fcntl(p->cons, F_SETPIPE_SZ, pipesize * 5 / 4);
#endif
	/* never wait for room in the pipe */
	fcntl(p->prod, F_SETFL, O_NONBLOCK);

	/* The pattern is copied with write() and not vmsplice(), which the
	 * default seccomp profiles of the containers refuse. The pages of the
	 * pipe are filled one after the other, so the pattern has no gap.
	 */
	data = malloc(pipesize);
	if (!data) {
		put_pipe(p);
		master_pipe_failed = 1;
		if (!tid)
			ha_warning("Not enough memory for the haterm master pipe, splicing disabled for haterm\n");
		return;
	}

	hstream_fill_response(data, pipesize);
	total = ret = 0;
	do {
		ret = write(p->prod, data + total, pipesize - total);
		if (ret > 0)
			total += ret;
	} while (ret > 0 && total < pipesize);
	free(data);

	if (total < 60*1024) {
		/* Older kernels were limited to around 60-61 kB */
		kill_pipe(p);
		master_pipe_failed = 1;
		if (!tid)
			ha_warning("Failed to fill haterm master pipe after %lu bytes, splicing disabled for haterm\n", (ulong)total);
		return;
	}

	master_pipe = p;
	master_pipesize = total;
	if (master_pipesize < pipesize) {
		if (!tid)
			ha_warning("Splicing in haterm is limited to %lu bytes\n", (ulong)master_pipesize);
	}
}

static void hstream_deinit(void)
{
	if (master_pipe)
		kill_pipe(master_pipe);
	master_pipe = NULL;
	master_pipesize = 0;
}

REGISTER_PER_THREAD_DEINIT(hstream_deinit);
#endif

REGISTER_POST_CHECK(hstream_build_responses);
