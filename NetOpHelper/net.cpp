// net.cpp (libnl-only; NO `tc`, NO `ip`)
// Build (qmake):
//   CONFIG += link_pkgconfig
//   PKGCONFIG += libnl-3.0 libnl-route-3.0
//
// Requires CAP_NET_ADMIN.
// Keeps modprobe helper (CAP_SYS_MODULE if you want auto-load).

#include "net.h"

#include <QtGlobal>
#include <QFile>
#include <QIODevice>
#include <QProcess>
#include <QRegularExpression>
#include <QStringList>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <functional>
#include <vector>

#include <arpa/inet.h> // htons
#include <net/if.h>
#include <sys/socket.h>

#include <linux/if_ether.h>       // ETH_P_IP / ETH_P_IPV6
#include <linux/if_link.h>
#include <linux/pkt_cls.h>
#include <linux/pkt_sched.h>
#include <linux/rtnetlink.h>
#include <linux/tc_act/tc_mirred.h>

extern "C" {
#include <netlink/attr.h>
#include <netlink/handlers.h>
#include <netlink/msg.h>
#include <netlink/netlink.h>
#include <netlink/socket.h>
}

// ---------------------------------------------------------------------
// Flower attribute IDs
// ---------------------------------------------------------------------
#ifndef TCA_FLOWER_CLASSID
#define TCA_FLOWER_CLASSID 1
#endif
#ifndef TCA_FLOWER_KEY_ETH_TYPE
#define TCA_FLOWER_KEY_ETH_TYPE 8
#endif
#ifndef TCA_FLOWER_KEY_IP_PROTO
#define TCA_FLOWER_KEY_IP_PROTO 9
#endif

#ifndef TCA_FLOWER_KEY_TCP_SRC
#define TCA_FLOWER_KEY_TCP_SRC 18
#endif
#ifndef TCA_FLOWER_KEY_TCP_DST
#define TCA_FLOWER_KEY_TCP_DST 19
#endif
#ifndef TCA_FLOWER_KEY_UDP_SRC
#define TCA_FLOWER_KEY_UDP_SRC 20
#endif
#ifndef TCA_FLOWER_KEY_UDP_DST
#define TCA_FLOWER_KEY_UDP_DST 21
#endif

// ---------------------------------------------------------------------
// CAKE attribute fallback
// ---------------------------------------------------------------------
#ifndef TCA_CAKE_BASE_RATE64
#define TCA_CAKE_BASE_RATE64 1
#endif

// ---------------------------------------------------------------------
// rtattr* vs nlattr* cast helpers
// ---------------------------------------------------------------------
static inline nlattr* as_nlattr(rtattr* rta) { return reinterpret_cast<nlattr*>(rta); }
static inline const nlattr* as_nlattr(const rtattr* rta) { return reinterpret_cast<const nlattr*>(rta); }

// ---------------------------------------------------------------------
// misc helpers
// ---------------------------------------------------------------------
static QString nlErr(int rc) { return QString::fromUtf8(nl_geterror(rc)); }

static QString joinCmd(const QString& prog, const QStringList& args)
{
    QString out = prog;
    for (const auto& a : args) out += " " + a;
    return out;
}

static inline quint32 handleMake(quint16 maj, quint16 min)
{
    return (quint32(maj) << 16) | quint32(min);
}

static inline quint64 mbitToBps(double mbit)
{
    if (mbit < 0.1) mbit = 0.1;
    return (quint64)std::llround(mbit * 1000.0 * 1000.0);
}

// Gaming: still latency-focused, but less harsh on download than upload
static double presetDownMultiplier(QosPreset preset)
{
    switch (preset) {
    case QosPreset::LatencyGaming: return 0.97;
    case QosPreset::Balanced:      return 0.94;
    case QosPreset::DownloadMax:   return 0.985;
    }
    return 0.94;
}

static double presetUpMultiplier(QosPreset preset)
{
    switch (preset) {
    case QosPreset::LatencyGaming: return 0.70;
    case QosPreset::Balanced:      return 0.90;
    case QosPreset::DownloadMax:   return 0.97;
    }
    return 0.90;
}

static inline quint32 classidFor(QosClass cls)
{
    switch (cls) {
    case QosClass::High:   return handleMake(1, 10);
    case QosClass::Normal: return handleMake(1, 20);
    case QosClass::Bulk:   return handleMake(1, 30);
    }
    return handleMake(1, 20);
}

static inline quint8 ipProtoFor(L4Proto p) { return (p == L4Proto::TCP) ? IPPROTO_TCP : IPPROTO_UDP; }

// ---------------------------------------------------------------------
// modprobe helper
// ---------------------------------------------------------------------
bool ensureKernelModuleLoaded(const QString& moduleName, QString* errorOut)
{
    const QString mod = moduleName.trimmed();
    if (mod.isEmpty()) {
        if (errorOut) *errorOut = "ensureKernelModuleLoaded: moduleName is empty.";
        return false;
    }

    QProcess p;
    p.start("modprobe", {mod});
    if (!p.waitForFinished(-1)) {
        if (errorOut) *errorOut = "modprobe hung: " + mod;
        return false;
    }
    if (p.exitCode() != 0) {
        if (errorOut) {
            *errorOut =
                "Failed to modprobe '" + mod + "'.\n"
                                               "Command: " + joinCmd("modprobe", {mod}) + "\n"
                                               "stderr:\n" + QString::fromUtf8(p.readAllStandardError()).trimmed();
        }
        return false;
    }
    if (errorOut) errorOut->clear();
    return true;
}

// ---------------------------------------------------------------------
// Netlink socket RAII
// ---------------------------------------------------------------------
class NlSock {
public:
    ~NlSock() { if (sk_) nl_socket_free(sk_); }

    bool open(QString* errOut)
    {
        sk_ = nl_socket_alloc();
        if (!sk_) { if (errOut) *errOut = "nl_socket_alloc failed."; return false; }

        const int rc = nl_connect(sk_, NETLINK_ROUTE);
        if (rc < 0) { if (errOut) *errOut = "nl_connect failed: " + nlErr(rc); return false; }

        nl_socket_set_buffer_size(sk_, 1 << 20, 1 << 20);
        return true;
    }

    nl_sock* get() const { return sk_; }

private:
    nl_sock* sk_ = nullptr;
};

// ---------------------------------------------------------------------
// send + ack
// ---------------------------------------------------------------------
static bool nlSendAndAck(nl_sock* sk, nl_msg* msg, QString* errOut)
{
    const int rcSend = nl_send_auto(sk, msg);
    if (rcSend < 0) {
        if (errOut) *errOut = "nl_send_auto failed: " + nlErr(rcSend);
        return false;
    }
    const int rcAck = nl_wait_for_ack(sk);
    if (rcAck < 0) {
        if (errOut) *errOut = "netlink ack failed: " + nlErr(rcAck);
        return false;
    }
    if (errOut) errOut->clear();
    return true;
}

// ---------------------------------------------------------------------
// default route resolver
// ---------------------------------------------------------------------
static bool ifindexToName(int ifindex, QString* outIfname, QString* errOut)
{
    if (!outIfname) return false;
    outIfname->clear();

    char buf[IF_NAMESIZE]{};
    if (if_indextoname((unsigned)ifindex, buf)) {
        *outIfname = QString::fromUtf8(buf);
        if (errOut) errOut->clear();
        return true;
    }
    if (errOut) *errOut = "if_indextoname failed for ifindex=" + QString::number(ifindex);
    return false;
}

bool resolveDefaultWanInterface(QString* outIfname, QString* errorOut)
{
    if (!outIfname) {
        if (errorOut) *errorOut = "resolveDefaultWanInterface: outIfname is null.";
        return false;
    }
    outIfname->clear();

    NlSock ns;
    QString err;
    if (!ns.open(&err)) { if (errorOut) *errorOut = err; return false; }
    nl_sock* sk = ns.get();

    auto findDefaultOif = [&](int family, int* outOif)->bool {
        *outOif = 0;

        nl_msg* req = nlmsg_alloc();
        if (!req) return false;

        nlmsghdr* nh = nlmsg_put(req, NL_AUTO_PORT, NL_AUTO_SEQ,
                                 RTM_GETROUTE, sizeof(rtmsg),
                                 NLM_F_REQUEST | NLM_F_DUMP);

        rtmsg r{};
        r.rtm_family = (uint8_t)family;
        std::memcpy(nlmsg_data(nh), &r, sizeof(r));

        struct Ctx { int fam; int oif; } ctx{family, 0};

        nl_cb* cb = nl_cb_alloc(NL_CB_DEFAULT);
        if (!cb) { nlmsg_free(req); return false; }

        nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, [](nl_msg* msg, void* arg)->int {
            auto* c = (Ctx*)arg;
            nlmsghdr* nh = nlmsg_hdr(msg);
            rtmsg* r = (rtmsg*)nlmsg_data(nh);

            if (r->rtm_family != c->fam) return NL_OK;
            if (r->rtm_dst_len != 0) return NL_OK;

            nlattr* tb[RTA_MAX + 1]{};
            nla_parse(tb, RTA_MAX, as_nlattr(RTM_RTA(r)),
                      nh->nlmsg_len - NLMSG_LENGTH(sizeof(*r)), nullptr);

            if (tb[RTA_OIF]) {
                c->oif = (int)nla_get_u32(tb[RTA_OIF]);
                return NL_STOP;
            }
            return NL_OK;
        }, &ctx);

        (void)nl_send_auto(sk, req);
        const int rc = nl_recvmsgs(sk, cb);

        nl_cb_put(cb);
        nlmsg_free(req);

        if (rc < 0) return false;
        if (ctx.oif == 0) return false;
        *outOif = ctx.oif;
        return true;
    };

    int oif = 0;
    if (!findDefaultOif(AF_INET, &oif)) {
        if (!findDefaultOif(AF_INET6, &oif)) {
            if (errorOut) *errorOut = "Could not resolve default route interface via netlink.";
            return false;
        }
    }

    QString ifn;
    if (!ifindexToName(oif, &ifn, &err)) { if (errorOut) *errorOut = err; return false; }

    *outIfname = ifn;
    if (errorOut) errorOut->clear();
    return true;
}

static bool resolveWanIfNeeded(QosConfig* cfgInOut, QString* errOut)
{
    if (!cfgInOut) { if (errOut) *errOut = "Internal error: cfgInOut is null."; return false; }

    QString wan = cfgInOut->wanIf.trimmed();
    if (wan.isEmpty() || wan.compare("default", Qt::CaseInsensitive) == 0) {
        QString resolved, err;
        if (!resolveDefaultWanInterface(&resolved, &err)) { if (errOut) *errOut = err; return false; }
        cfgInOut->wanIf = resolved;
    }
    return true;
}

// ---------------------------------------------------------------------
// Link management: create IFB and set UP via netlink
// ---------------------------------------------------------------------
static bool nlLinkSetUp(nl_sock* sk, int ifindex, QString* errOut)
{
    nl_msg* msg = nlmsg_alloc();
    if (!msg) { if (errOut) *errOut = "nlmsg_alloc failed (SETLINK)."; return false; }

    nlmsghdr* nh = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ,
                             RTM_NEWLINK, sizeof(ifinfomsg),
                             NLM_F_REQUEST | NLM_F_ACK);

    ifinfomsg ifm{};
    ifm.ifi_family = AF_UNSPEC;
    ifm.ifi_index  = ifindex;
    ifm.ifi_change = IFF_UP;
    ifm.ifi_flags  = IFF_UP;
    std::memcpy(nlmsg_data(nh), &ifm, sizeof(ifm));

    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

static bool nlCreateIfb(nl_sock* sk, const QString& ifname, QString* errOut)
{
    nl_msg* msg = nlmsg_alloc();
    if (!msg) { if (errOut) *errOut = "nlmsg_alloc failed (NEWLINK ifb)."; return false; }

    nlmsghdr* nh = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ,
                             RTM_NEWLINK, sizeof(ifinfomsg),
                             NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL);

    ifinfomsg ifm{};
    ifm.ifi_family = AF_UNSPEC;
    std::memcpy(nlmsg_data(nh), &ifm, sizeof(ifm));

    const QByteArray n = ifname.toUtf8();
    nla_put(msg, IFLA_IFNAME, n.size() + 1, n.constData());

    nlattr* li = nla_nest_start(msg, IFLA_LINKINFO);
    if (!li) { nlmsg_free(msg); if (errOut) *errOut = "nla_nest_start(IFLA_LINKINFO) failed."; return false; }

    nla_put_string(msg, IFLA_INFO_KIND, "ifb");
    nla_nest_end(msg, li);

    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

static bool ensureIfbUp(nl_sock* sk, const QosConfig& cfg, int* outIfbIndex, QString* errOut)
{
    if (outIfbIndex) *outIfbIndex = 0;

    const QByteArray ifbName = cfg.ifbIf.toUtf8();
    int idx = (int)if_nametoindex(ifbName.constData());

    if (idx == 0) {
        if (cfg.autoLoadKernelModules) {
            QString dummy;
            (void)ensureKernelModuleLoaded("ifb", &dummy);
        }
        QString e1;
        if (!nlCreateIfb(sk, cfg.ifbIf, &e1)) {
            idx = (int)if_nametoindex(ifbName.constData());
            if (idx == 0) {
                if (errOut) *errOut = "Failed to create IFB '" + cfg.ifbIf + "':\n" + e1;
                return false;
            }
        } else {
            idx = (int)if_nametoindex(ifbName.constData());
            if (idx == 0) { if (errOut) *errOut = "IFB created but if_nametoindex still fails."; return false; }
        }
    }

    QString e2;
    if (!nlLinkSetUp(sk, idx, &e2)) {
        if (errOut) *errOut = "Failed to set IFB UP: " + e2;
        return false;
    }

    if (outIfbIndex) *outIfbIndex = idx;
    if (errOut) errOut->clear();
    return true;
}

// ---------------------------------------------------------------------
// TC netlink message builders
// ---------------------------------------------------------------------
static nl_msg* nlNewTcMsg(int rtmType, int flags, int ifindex, quint32 parent, quint32 handle, quint32 info)
{
    nl_msg* msg = nlmsg_alloc();
    if (!msg) return nullptr;

    nlmsghdr* nh = nlmsg_put(msg, NL_AUTO_PORT, NL_AUTO_SEQ,
                             rtmType, sizeof(tcmsg), flags);
    if (!nh) { nlmsg_free(msg); return nullptr; }

    tcmsg t{};
    t.tcm_family  = AF_UNSPEC;
    t.tcm_ifindex = ifindex;
    t.tcm_parent  = parent;
    t.tcm_handle  = handle;
    t.tcm_info    = info;

    std::memcpy(nlmsg_data(nh), &t, sizeof(t));
    return msg;
}

static bool tcNewQdisc(nl_sock* sk, int ifindex, quint32 parent, quint32 handle,
                       const char* kind,
                       const std::function<void(nl_msg*)>& addOptions,
                       QString* errOut)
{
    nl_msg* msg = nlNewTcMsg(RTM_NEWQDISC,
                             NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                             ifindex, parent, handle, 0);
    if (!msg) { if (errOut) *errOut = "Failed to allocate NEWQDISC netlink msg."; return false; }

    nla_put_string(msg, TCA_KIND, kind);

    if (addOptions) {
        nlattr* opt = nla_nest_start(msg, TCA_OPTIONS);
        if (!opt) { nlmsg_free(msg); if (errOut) *errOut = "nla_nest_start(TCA_OPTIONS) failed."; return false; }
        addOptions(msg);
        nla_nest_end(msg, opt);
    }

    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

static bool tcDelQdisc(nl_sock* sk, int ifindex, quint32 parent, quint32 handle, QString* errOut)
{
    nl_msg* msg = nlNewTcMsg(RTM_DELQDISC, NLM_F_REQUEST | NLM_F_ACK, ifindex, parent, handle, 0);
    if (!msg) { if (errOut) *errOut = "Failed to allocate DELQDISC netlink msg."; return false; }
    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

static bool tcNewClass(nl_sock* sk, int ifindex, quint32 parent, quint32 classid,
                       const char* kind,
                       const std::function<void(nl_msg*)>& addOptions,
                       QString* errOut)
{
    nl_msg* msg = nlNewTcMsg(RTM_NEWTCLASS,
                             NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                             ifindex, parent, classid, 0);
    if (!msg) { if (errOut) *errOut = "Failed to allocate NEWTCLASS netlink msg."; return false; }

    nla_put_string(msg, TCA_KIND, kind);

    if (addOptions) {
        nlattr* opt = nla_nest_start(msg, TCA_OPTIONS);
        if (!opt) { nlmsg_free(msg); if (errOut) *errOut = "nla_nest_start(TCA_OPTIONS) failed."; return false; }
        addOptions(msg);
        nla_nest_end(msg, opt);
    }

    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

static bool tcNewFilter(nl_sock* sk, int ifindex, quint32 parent, quint32 handle, quint32 info,
                        const char* kind,
                        const std::function<void(nl_msg*)>& addOptions,
                        QString* errOut)
{
    nl_msg* msg = nlNewTcMsg(RTM_NEWTFILTER,
                             NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
                             ifindex, parent, handle, info);
    if (!msg) { if (errOut) *errOut = "Failed to allocate NEWTFILTER netlink msg."; return false; }

    nla_put_string(msg, TCA_KIND, kind);

    if (addOptions) {
        nlattr* opt = nla_nest_start(msg, TCA_OPTIONS);
        if (!opt) { nlmsg_free(msg); if (errOut) *errOut = "nla_nest_start(TCA_OPTIONS) failed."; return false; }
        addOptions(msg);
        nla_nest_end(msg, opt);
    }

    const bool ok = nlSendAndAck(sk, msg, errOut);
    nlmsg_free(msg);
    return ok;
}

// ---------------------------------------------------------------------
// ingress redirect
// ---------------------------------------------------------------------
static bool addMirredRedirectAction(nl_msg* msg, int toIfindex)
{
    nlattr* act = nla_nest_start(msg, TCA_FLOWER_ACT);
    if (!act) return false;

    nlattr* a1 = nla_nest_start(msg, 1);
    if (!a1) return false;

    nla_put_string(msg, TCA_ACT_KIND, "mirred");

    nlattr* aopt = nla_nest_start(msg, TCA_ACT_OPTIONS);
    if (!aopt) return false;

    tc_mirred m{};
    m.index   = 1;
    m.action  = TC_ACT_STOLEN;
    m.eaction = TCA_EGRESS_REDIR;
    m.ifindex = (quint32)toIfindex;

    nla_put(msg, TCA_MIRRED_PARMS, sizeof(m), &m);

    nla_nest_end(msg, aopt);
    nla_nest_end(msg, a1);
    nla_nest_end(msg, act);
    return true;
}

static bool ensureIngressRedirect(nl_sock* sk, int wanIfindex, int ifbIfindex, const QosConfig& cfg, QString* errOut)
{
    if (cfg.autoLoadKernelModules) {
        QString dummy;
        (void)ensureKernelModuleLoaded("sch_ingress", &dummy);
        (void)ensureKernelModuleLoaded("cls_flower",  &dummy);
        (void)ensureKernelModuleLoaded("act_mirred",  &dummy);
    }

    {
        QString dummy;
        (void)tcNewQdisc(sk, wanIfindex,
                          (quint32)TC_H_INGRESS, (quint32)0xffff0000u,
                          "ingress", nullptr, &dummy);
    }

    auto addOne = [&](quint16 eth, quint16 prio, QString* eOut)->bool {
        const quint32 parent = 0xffff0000u;
        const quint32 handle = 1;
        const quint32 info   = (quint32(prio) << 16) | (quint32)htons(eth);

        return tcNewFilter(sk, wanIfindex, parent, handle, info, "flower",
                           [&](nl_msg* m) {
                               nla_put_u16(m, TCA_FLOWER_KEY_ETH_TYPE, htons(eth));
                               (void)addMirredRedirectAction(m, ifbIfindex);
                           },
                           eOut);
    };

    QString e4, e6;
    if (!addOne(ETH_P_IP,   49152, &e4)) { if (errOut) *errOut = "Ingress redirect v4 failed: " + e4; return false; }
    if (!addOne(ETH_P_IPV6, 49151, &e6)) { if (errOut) *errOut = "Ingress redirect v6 failed: " + e6; return false; }

    if (errOut) errOut->clear();
    return true;
}

// ---------------------------------------------------------------------
// CAKE
// ---------------------------------------------------------------------
static bool applyCakeRoot(nl_sock* sk, int ifindex, double rateMbit, quint32 handle, QString* errOut)
{
    const quint64 bps = mbitToBps(rateMbit);

    return tcNewQdisc(sk,
                      ifindex,
                      (quint32)TC_H_ROOT,
                      handle,
                      "cake",
                      [&](nl_msg* m) {
                          nla_put_u64(m, TCA_CAKE_BASE_RATE64, bps);
                      },
                      errOut);
}

// ---------------------------------------------------------------------
// HTB helpers
// ---------------------------------------------------------------------
struct Psched {
    bool ok = false;
    double tick_in_usec = 1.0;
};

static bool readProcNetPsched(Psched* out, QString* errOut)
{
    if (!out) return false;
    *out = Psched{};

    QFile f("/proc/net/psched");
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errOut) *errOut = "Failed to open /proc/net/psched";
        return false;
    }

    const QString line = QString::fromUtf8(f.readAll()).trimmed();
    const QStringList parts = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
    if (parts.size() < 2) {
        if (errOut) *errOut = "Unexpected /proc/net/psched format: " + line;
        return false;
    }

    bool ok1=false, ok2=false;
    const quint64 t2us = parts[0].toULongLong(&ok1, 16);
    const quint64 us2t = parts[1].toULongLong(&ok2, 16);
    if (!ok1 || !ok2 || us2t == 0) {
        if (errOut) *errOut = "Failed to parse /proc/net/psched: " + line;
        return false;
    }

    out->tick_in_usec = double(t2us) / double(us2t);
    if (out->tick_in_usec <= 0.0) out->tick_in_usec = 1.0;

    out->ok = true;
    if (errOut) errOut->clear();
    return true;
}

static inline quint32 usecToTicks(const Psched& ps, double usec)
{
    if (!ps.ok || ps.tick_in_usec <= 0.0) return (quint32)llround(usec);
    return (quint32)llround(usec / ps.tick_in_usec);
}

static inline quint32 burstBytesToBufferTicks(const Psched& ps, quint64 rateBytesPerSec, quint32 burstBytes)
{
    if (rateBytesPerSec == 0) return 1;
    const double usec = (double(burstBytes) * 1e6) / double(rateBytesPerSec);
    quint32 t = usecToTicks(ps, usec);
    if (t == 0) t = 1;
    return t;
}

static void buildRateTable(const Psched& ps, quint64 rateBytesPerSec, std::vector<quint32>* out)
{
    out->assign(TC_RTAB_SIZE, 0);
    for (int i = 0; i < TC_RTAB_SIZE; ++i) {
        const quint32 sz = quint32(i + 1);
        (*out)[i] = burstBytesToBufferTicks(ps, rateBytesPerSec, sz);
    }
}

static void fillRatespec(tc_ratespec* r, quint64 rateBytesPerSec)
{
    std::memset(r, 0, sizeof(*r));
    r->cell_log  = 0;
    r->linklayer = TC_LINKLAYER_ETHERNET;
    r->overhead  = 0;
    r->mpu       = 0;

    if (rateBytesPerSec > 0xffffffffULL) rateBytesPerSec = 0xffffffffULL;
    if (rateBytesPerSec == 0) rateBytesPerSec = 1;
    r->rate = (quint32)rateBytesPerSec;
}

static bool applyHtbRoot(nl_sock* sk, int ifindex, QString* errOut)
{
    return tcNewQdisc(sk, ifindex, (quint32)TC_H_ROOT, handleMake(1,0), "htb",
                      [&](nl_msg* m) {
                          tc_htb_glob g{};
                          std::memset(&g, 0, sizeof(g));
                          g.version      = 3;
                          g.rate2quantum = 10;
                          g.defcls       = 20;
                          nla_put(m, TCA_HTB_INIT, sizeof(g), &g);
                      },
                      errOut);
}

static bool applyHtbClass(nl_sock* sk,
                          int ifindex,
                          quint32 parent,
                          quint32 classid,
                          quint64 rateBps,
                          quint64 ceilBps,
                          quint32 prio,
                          QString* errOut)
{
    Psched ps;
    QString perr;
    if (!readProcNetPsched(&ps, &perr)) {
        if (errOut) *errOut = perr;
        return false;
    }

    quint64 rateBytes = std::max<quint64>(1, rateBps / 8);
    quint64 ceilBytes = std::max<quint64>(1, ceilBps / 8);

    const quint32 burst  = 16 * 1024;
    const quint32 cburst = 16 * 1024;

    const quint32 buffer  = burstBytesToBufferTicks(ps, rateBytes, burst);
    const quint32 cbuffer = burstBytesToBufferTicks(ps, ceilBytes, cburst);

    std::vector<quint32> rtab, ctab;
    buildRateTable(ps, rateBytes, &rtab);
    buildRateTable(ps, ceilBytes, &ctab);

    auto addOpts = [&](nl_msg* m) {
        tc_htb_opt opt{};
        std::memset(&opt, 0, sizeof(opt));

        fillRatespec(&opt.rate, rateBytes);
        fillRatespec(&opt.ceil, ceilBytes);

        opt.buffer  = buffer;
        opt.cbuffer = cbuffer;

        quint64 q = std::max<quint64>(1500, rateBytes / 100);
        if (q > 1u << 20) q = 1u << 20;
        opt.quantum = (quint32)q;

        opt.prio = prio;
        opt.level = (parent == handleMake(1,0)) ? 0 : 1;

        nla_put(m, TCA_HTB_PARMS, sizeof(opt), &opt);
        nla_put(m, TCA_HTB_RTAB,  int(rtab.size() * sizeof(quint32)), rtab.data());
        nla_put(m, TCA_HTB_CTAB,  int(ctab.size() * sizeof(quint32)), ctab.data());
    };

    return tcNewClass(sk, ifindex, parent, classid, "htb", addOpts, errOut);
}

static bool attachFqCodelLeaf(nl_sock* sk, int ifindex, quint32 parentClassid, quint16 handleMaj, QString* errOut)
{
    const quint32 handle = handleMake(handleMaj, 0);
    return tcNewQdisc(sk, ifindex, parentClassid, handle, "fq_codel", nullptr, errOut);
}

// ---------------------------------------------------------------------
// Port classification: flower -> classid
// ---------------------------------------------------------------------
static QString fmtFlowerAttempt(int ifindex, quint16 ethType, quint8 ipProto, bool matchDst, quint16 port,
                                quint32 classid, quint32 prio)
{
    const char* fam = (ethType == ETH_P_IP) ? "ipv4" : (ethType == ETH_P_IPV6 ? "ipv6" : "eth?");
    const char* pp  = (ipProto == IPPROTO_TCP) ? "tcp" : (ipProto == IPPROTO_UDP ? "udp" : "ip?");
    const char* dir = matchDst ? "dst" : "src";
    return QString("ifindex=%1 %2 %3 %4port=%5 classid=0x%6 prio=%7")
        .arg(ifindex).arg(fam).arg(pp).arg(dir).arg(port)
        .arg(QString::number(classid, 16)).arg(prio);
}

static bool addFlowerPortClassify(nl_sock* sk, int ifindex,
                                  quint16 ethType,
                                  quint8 ipProto,
                                  bool matchDst, quint16 port,
                                  quint32 classid,
                                  quint32 prio,
                                  QString* errOut)
{
    const quint32 parent = handleMake(1,0);
    const quint32 handle = 1;
    const quint32 info   = (prio << 16) | (quint32)htons(ethType);

    const int portAttr =
        (ipProto == IPPROTO_TCP)
            ? (matchDst ? TCA_FLOWER_KEY_TCP_DST : TCA_FLOWER_KEY_TCP_SRC)
            : (matchDst ? TCA_FLOWER_KEY_UDP_DST : TCA_FLOWER_KEY_UDP_SRC);

    QString localErr;
    const bool ok = tcNewFilter(sk, ifindex, parent, handle, info, "flower",
                                [&](nl_msg* m) {
                                    nla_put_u16(m, TCA_FLOWER_KEY_ETH_TYPE, htons(ethType));
                                    nla_put_u8(m,  TCA_FLOWER_KEY_IP_PROTO, ipProto);

                                    const quint16 p = htons(port);
                                    nla_put_u16(m, portAttr, p);

                                    nla_put_u32(m, TCA_FLOWER_CLASSID, classid);
                                },
                                &localErr);

    if (!ok) {
        if (localErr.trimmed().isEmpty()) {
            localErr = "flower filter install failed: " + fmtFlowerAttempt(ifindex, ethType, ipProto, matchDst, port, classid, prio);
        } else {
            localErr = localErr + "\nAttempt: " + fmtFlowerAttempt(ifindex, ethType, ipProto, matchDst, port, classid, prio);
        }
        if (errOut) *errOut = localErr;
        return false;
    }

    if (errOut) errOut->clear();
    return true;
}

static bool applyPortRulesHtb(nl_sock* sk, int ifindex, const QList<PortRule>& rules, QString* errOut)
{
    if (rules.isEmpty()) { if (errOut) errOut->clear(); return true; }

    for (const PortRule& r : rules) {
        if (r.port == 0) continue;

        const quint8  ipP = ipProtoFor(r.proto);
        const quint32 cls = classidFor(r.cls);
        const quint32 base = 1000u + (quint32)r.port;

        QString e;

        if (!addFlowerPortClassify(sk, ifindex, ETH_P_IP, ipP, true,  r.port, cls, base + 0, &e)) {
            if (errOut) *errOut = e.isEmpty() ? "flower filter install failed (ipv4 dst) (no details)" : e;
            return false;
        }
        if (!addFlowerPortClassify(sk, ifindex, ETH_P_IP, ipP, false, r.port, cls, base + 1, &e)) {
            if (errOut) *errOut = e.isEmpty() ? "flower filter install failed (ipv4 src) (no details)" : e;
            return false;
        }

        if (!addFlowerPortClassify(sk, ifindex, ETH_P_IPV6, ipP, true,  r.port, cls, base + 10000u + 0u, &e)) {
            if (errOut) *errOut = e.isEmpty() ? "flower filter install failed (ipv6 dst) (no details)" : e;
            return false;
        }
        if (!addFlowerPortClassify(sk, ifindex, ETH_P_IPV6, ipP, false, r.port, cls, base + 10000u + 1u, &e)) {
            if (errOut) *errOut = e.isEmpty() ? "flower filter install failed (ipv6 src) (no details)" : e;
            return false;
        }
    }

    if (errOut) errOut->clear();
    return true;
}

// ---------------------------------------------------------------------
// Internal clear using an existing socket
// ---------------------------------------------------------------------
static void clearQosOnIfindices(nl_sock* sk, int wanIdx, int ifbIdx)
{
    QString dummy;

    (void)tcDelQdisc(sk, wanIdx, (quint32)TC_H_ROOT, 0, &dummy);
    (void)tcDelQdisc(sk, wanIdx, (quint32)TC_H_INGRESS, (quint32)0xffff0000u, &dummy);

    if (ifbIdx != 0) {
        (void)tcDelQdisc(sk, ifbIdx, (quint32)TC_H_ROOT, 0, &dummy);
        (void)tcDelQdisc(sk, ifbIdx, (quint32)TC_H_INGRESS, (quint32)0xffff0000u, &dummy);
    }
}

// ---------------------------------------------------------------------
// public API: clear/apply
// ---------------------------------------------------------------------
bool clearQos(const QosConfig& cfgIn, QString* errorOut)
{
    QosConfig cfg = cfgIn;
    if (cfg.ifbIf.trimmed().isEmpty()) cfg.ifbIf = "ifb0";
    if (!resolveWanIfNeeded(&cfg, errorOut)) return false;

    const int wanIdx = (int)if_nametoindex(cfg.wanIf.toUtf8().constData());
    const int ifbIdx = (int)if_nametoindex(cfg.ifbIf.toUtf8().constData());

    if (wanIdx == 0) { if (errorOut) *errorOut = "WAN not found: " + cfg.wanIf; return false; }

    NlSock ns;
    QString err;
    if (!ns.open(&err)) { if (errorOut) *errorOut = err; return false; }

    clearQosOnIfindices(ns.get(), wanIdx, ifbIdx);

    if (errorOut) errorOut->clear();
    return true;
}

bool applyQos(const QosConfig& cfgIn, const QList<PortRule>& portRules, QString* errorOut)
{
    QosConfig cfg = cfgIn;
    if (cfg.ifbIf.trimmed().isEmpty()) cfg.ifbIf = "ifb0";

    auto fail = [&](const QString& m)->bool { if (errorOut) *errorOut = m; return false; };

    if (!resolveWanIfNeeded(&cfg, errorOut)) return false;

    if (cfg.downMbit <= 0.0 || cfg.upMbit <= 0.0)
        return fail("downMbit/upMbit must be > 0.");

    const int wanIdx = (int)if_nametoindex(cfg.wanIf.toUtf8().constData());
    if (wanIdx == 0) return fail("WAN not found: " + cfg.wanIf);

    NlSock ns;
    QString err;
    if (!ns.open(&err)) return fail(err);
    nl_sock* sk = ns.get();

    int ifbIdx = 0;
    if (!ensureIfbUp(sk, cfg, &ifbIdx, &err)) return fail(err);

    clearQosOnIfindices(sk, wanIdx, ifbIdx);

    if (!ensureIngressRedirect(sk, wanIdx, ifbIdx, cfg, &err)) return fail(err);

    const double dlRate = cfg.downMbit * presetDownMultiplier(cfg.preset);
    const double ulRate = cfg.upMbit   * presetUpMultiplier(cfg.preset);

    if (cfg.mode == QosMode::SimpleCake) {
        if (cfg.autoLoadKernelModules) {
            QString dummy;
            (void)ensureKernelModuleLoaded("sch_cake", &dummy);
        }

        const quint32 wanCakeHandle = handleMake(0x8003, 0);
        const quint32 ifbCakeHandle = handleMake(0x8004, 0);

        if (!applyCakeRoot(sk, wanIdx, ulRate, wanCakeHandle, &err))
            return fail("CAKE on WAN failed:\n" + err);

        if (!applyCakeRoot(sk, ifbIdx, dlRate, ifbCakeHandle, &err))
            return fail("CAKE on IFB failed:\n" + err);

        if (errorOut) errorOut->clear();
        return true;
    }

    if (cfg.mode == QosMode::HierarchicalHtb) {
        if (cfg.autoLoadKernelModules) {
            QString dummy;
            (void)ensureKernelModuleLoaded("sch_htb", &dummy);
            (void)ensureKernelModuleLoaded("sch_fq_codel", &dummy);
            (void)ensureKernelModuleLoaded("cls_flower", &dummy);
        }

        if (!applyHtbRoot(sk, wanIdx, &err)) return fail("HTB root on WAN failed:\n" + err);
        if (!applyHtbRoot(sk, ifbIdx, &err)) return fail("HTB root on IFB failed:\n" + err);

        const quint64 ulBps = mbitToBps(ulRate);
        const quint64 dlBps = mbitToBps(dlRate);

        auto mk = [](quint64 total, double frac)->quint64 {
            quint64 v = (quint64)std::llround(double(total) * frac);
            if (v < 100000ull) v = 100000ull;
            return v;
        };

        const quint64 ulHi = mk(ulBps, 0.10), ulNo = mk(ulBps, 0.80), ulBu = mk(ulBps, 0.10);
        const quint64 dlHi = mk(dlBps, 0.10), dlNo = mk(dlBps, 0.80), dlBu = mk(dlBps, 0.10);

        if (!applyHtbClass(sk, wanIdx, handleMake(1,0), handleMake(1,1),  ulBps, ulBps, 0, &err))
            return fail("WAN class 1:1 failed:\n" + err);
        if (!applyHtbClass(sk, ifbIdx, handleMake(1,0), handleMake(1,1),  dlBps, dlBps, 0, &err))
            return fail("IFB class 1:1 failed:\n" + err);

        if (!applyHtbClass(sk, wanIdx, handleMake(1,1), handleMake(1,10), ulHi,  ulBps, 0, &err))
            return fail("WAN class 1:10 failed:\n" + err);
        if (!applyHtbClass(sk, wanIdx, handleMake(1,1), handleMake(1,20), ulNo,  ulBps, 1, &err))
            return fail("WAN class 1:20 failed:\n" + err);
        if (!applyHtbClass(sk, wanIdx, handleMake(1,1), handleMake(1,30), ulBu,  ulBps, 2, &err))
            return fail("WAN class 1:30 failed:\n" + err);

        if (!applyHtbClass(sk, ifbIdx, handleMake(1,1), handleMake(1,10), dlHi,  dlBps, 0, &err))
            return fail("IFB class 1:10 failed:\n" + err);
        if (!applyHtbClass(sk, ifbIdx, handleMake(1,1), handleMake(1,20), dlNo,  dlBps, 1, &err))
            return fail("IFB class 1:20 failed:\n" + err);
        if (!applyHtbClass(sk, ifbIdx, handleMake(1,1), handleMake(1,30), dlBu,  dlBps, 2, &err))
            return fail("IFB class 1:30 failed:\n" + err);

        if (!attachFqCodelLeaf(sk, wanIdx, handleMake(1,10), 10, &err)) return fail("WAN fq_codel 1:10 failed:\n" + err);
        if (!attachFqCodelLeaf(sk, wanIdx, handleMake(1,20), 20, &err)) return fail("WAN fq_codel 1:20 failed:\n" + err);
        if (!attachFqCodelLeaf(sk, wanIdx, handleMake(1,30), 30, &err)) return fail("WAN fq_codel 1:30 failed:\n" + err);

        if (!attachFqCodelLeaf(sk, ifbIdx, handleMake(1,10), 10, &err)) return fail("IFB fq_codel 1:10 failed:\n" + err);
        if (!attachFqCodelLeaf(sk, ifbIdx, handleMake(1,20), 20, &err)) return fail("IFB fq_codel 1:20 failed:\n" + err);
        if (!attachFqCodelLeaf(sk, ifbIdx, handleMake(1,30), 30, &err)) return fail("IFB fq_codel 1:30 failed:\n" + err);

        if (!applyPortRulesHtb(sk, wanIdx, portRules, &err)) return fail("WAN port rules failed:\n" + err);
        if (!applyPortRulesHtb(sk, ifbIdx, portRules, &err)) return fail("IFB port rules failed:\n" + err);

        if (errorOut) errorOut->clear();
        return true;
    }

    return fail("Unsupported mode in net.cpp (expected SimpleCake or HierarchicalHtb).");
}

// ---------------------------------------------------------------------
// STATUS
// ---------------------------------------------------------------------
struct DumpCtx { QString text; };

static QString kindFromTcaKind(struct nlattr* kindAttr)
{
    if (!kindAttr) return {};
    return QString::fromUtf8((const char*)nla_data(kindAttr));
}

static int dumpQdiscCb(nl_msg* msg, void* arg)
{
    auto* ctx = (DumpCtx*)arg;
    nlmsghdr* nh = nlmsg_hdr(msg);
    tcmsg* t = (tcmsg*)nlmsg_data(nh);

    nlattr* tb[TCA_MAX + 1]{};
    rtattr* rta = (rtattr*)(((char*)t) + NLMSG_ALIGN(sizeof(*t)));
    int len = nh->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
    if (len < 0) len = 0;
    nla_parse(tb, TCA_MAX, as_nlattr(rta), len, nullptr);

    const QString kind = kindFromTcaKind(tb[TCA_KIND]);
    ctx->text += QString("qdisc kind=%1 parent=0x%2 handle=0x%3\n")
                     .arg(kind.isEmpty() ? "?" : kind)
                     .arg(QString("%1").arg((quint32)t->tcm_parent, 8, 16, QLatin1Char('0')))
                     .arg(QString("%1").arg((quint32)t->tcm_handle, 8, 16, QLatin1Char('0')));
    return NL_OK;
}

static int dumpClassCb(nl_msg* msg, void* arg)
{
    auto* ctx = (DumpCtx*)arg;
    nlmsghdr* nh = nlmsg_hdr(msg);
    tcmsg* t = (tcmsg*)nlmsg_data(nh);

    nlattr* tb[TCA_MAX + 1]{};
    rtattr* rta = (rtattr*)(((char*)t) + NLMSG_ALIGN(sizeof(*t)));
    int len = nh->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
    if (len < 0) len = 0;
    nla_parse(tb, TCA_MAX, as_nlattr(rta), len, nullptr);

    const QString kind = kindFromTcaKind(tb[TCA_KIND]);
    ctx->text += QString("class kind=%1 parent=0x%2 handle=0x%3\n")
                     .arg(kind.isEmpty() ? "?" : kind)
                     .arg(QString("%1").arg((quint32)t->tcm_parent, 8, 16, QLatin1Char('0')))
                     .arg(QString("%1").arg((quint32)t->tcm_handle, 8, 16, QLatin1Char('0')));
    return NL_OK;
}

static int dumpFilterCb(nl_msg* msg, void* arg)
{
    auto* ctx = (DumpCtx*)arg;
    nlmsghdr* nh = nlmsg_hdr(msg);
    tcmsg* t = (tcmsg*)nlmsg_data(nh);

    nlattr* tb[TCA_MAX + 1]{};
    rtattr* rta = (rtattr*)(((char*)t) + NLMSG_ALIGN(sizeof(*t)));
    int len = nh->nlmsg_len - NLMSG_LENGTH(sizeof(*t));
    if (len < 0) len = 0;
    nla_parse(tb, TCA_MAX, as_nlattr(rta), len, nullptr);

    const QString kind = kindFromTcaKind(tb[TCA_KIND]);
    ctx->text += QString("filter kind=%1 parent=0x%2 handle=0x%3 info=0x%4\n")
                     .arg(kind.isEmpty() ? "?" : kind)
                     .arg(QString("%1").arg((quint32)t->tcm_parent, 8, 16, QLatin1Char('0')))
                     .arg(QString("%1").arg((quint32)t->tcm_handle, 8, 16, QLatin1Char('0')))
                     .arg(QString("%1").arg((quint32)t->tcm_info,   8, 16, QLatin1Char('0')));
    return NL_OK;
}

static bool nlDump(int rtmType, int ifindex, int family, QString* outText, QString* errOut,
                   nl_recvmsg_msg_cb_t cbFn)
{
    if (!outText) return false;
    outText->clear();

    NlSock ns;
    QString err;
    if (!ns.open(&err)) { if (errOut) *errOut = err; return false; }
    nl_sock* sk = ns.get();

    nl_msg* req = nlmsg_alloc();
    if (!req) { if (errOut) *errOut = "nlmsg_alloc failed."; return false; }

    nlmsghdr* nh = nlmsg_put(req, NL_AUTO_PORT, NL_AUTO_SEQ, rtmType, sizeof(tcmsg),
                             NLM_F_REQUEST | NLM_F_DUMP);
    tcmsg t{};
    t.tcm_family  = (uint8_t)family;
    t.tcm_ifindex = ifindex;
    std::memcpy(nlmsg_data(nh), &t, sizeof(t));

    DumpCtx ctx;

    nl_cb* cb = nl_cb_alloc(NL_CB_DEFAULT);
    if (!cb) { nlmsg_free(req); if (errOut) *errOut = "nl_cb_alloc failed."; return false; }
    nl_cb_set(cb, NL_CB_VALID, NL_CB_CUSTOM, cbFn, &ctx);

    (void)nl_send_auto(sk, req);
    const int rc = nl_recvmsgs(sk, cb);

    nl_cb_put(cb);
    nlmsg_free(req);

    if (rc < 0) {
        if (errOut) *errOut = "netlink dump failed: " + nlErr(rc);
        return false;
    }

    *outText = ctx.text;
    if (errOut) errOut->clear();
    return true;
}

static bool ifExists(const QString& ifname)
{
    return if_nametoindex(ifname.toUtf8().constData()) != 0;
}

static void clearActivePortRules(QosStatus* st)
{
    st->wanActivePortRules.clear();
    st->ifbActivePortRules.clear();
}

bool queryQosStatus(const QosConfig& cfgIn, QosStatus* out, QString* errorOut)
{
    if (!out) { if (errorOut) *errorOut = "queryQosStatus: out is null."; return false; }
    *out = QosStatus{};

    QosConfig cfg = cfgIn;
    if (cfg.ifbIf.trimmed().isEmpty()) cfg.ifbIf = "ifb0";
    if (!resolveWanIfNeeded(&cfg, errorOut)) return false;

    const QString wan = cfg.wanIf.trimmed();
    const QString ifb = cfg.ifbIf.trimmed();
    if (wan.isEmpty() || ifb.isEmpty()) return false;

    out->resolvedWanIf = wan;
    out->resolvedIfbIf = ifb;

    out->ifbPresent = ifExists(ifb);

    const int wanIdx = (int)if_nametoindex(wan.toUtf8().constData());
    const int ifbIdx = (int)if_nametoindex(ifb.toUtf8().constData());
    if (wanIdx == 0) { if (errorOut) *errorOut = "WAN if_nametoindex failed: " + wan; return false; }

    QString err;

    (void)nlDump(RTM_GETQDISC, wanIdx, AF_UNSPEC, &out->wanQdiscRaw, &err, dumpQdiscCb);
    if (ifbIdx != 0) (void)nlDump(RTM_GETQDISC, ifbIdx, AF_UNSPEC, &out->ifbQdiscRaw, &err, dumpQdiscCb);

    out->ingressInstalled = out->wanQdiscRaw.contains("kind=ingress", Qt::CaseInsensitive);

    auto hasKind = [](const QString& s, const QString& k)->bool {
        return s.contains("kind=" + k, Qt::CaseInsensitive);
    };

    out->wanRootPresent = hasKind(out->wanQdiscRaw, "cake") || hasKind(out->wanQdiscRaw, "htb");
    out->qosActiveWan   = out->wanRootPresent;
    out->wanRootKind    = hasKind(out->wanQdiscRaw, "cake") ? "cake" : (hasKind(out->wanQdiscRaw, "htb") ? "htb" : "");

    out->ifbRootPresent = hasKind(out->ifbQdiscRaw, "cake") || hasKind(out->ifbQdiscRaw, "htb");
    out->qosActiveIfb   = out->ifbRootPresent;
    out->ifbRootKind    = hasKind(out->ifbQdiscRaw, "cake") ? "cake" : (hasKind(out->ifbQdiscRaw, "htb") ? "htb" : "");

    (void)nlDump(RTM_GETTCLASS, wanIdx, AF_UNSPEC, &out->wanClassRaw, &err, dumpClassCb);
    if (ifbIdx != 0) (void)nlDump(RTM_GETTCLASS, ifbIdx, AF_UNSPEC, &out->ifbClassRaw, &err, dumpClassCb);

    (void)nlDump(RTM_GETTFILTER, wanIdx, AF_UNSPEC, &out->wanIngressFilterRaw, &err, dumpFilterCb);
    if (ifbIdx != 0) (void)nlDump(RTM_GETTFILTER, ifbIdx, AF_UNSPEC, &out->ifbClassFilterRaw, &err, dumpFilterCb);

    out->redirectToIfb = false;

    out->modeGuessKnown = true;
    if (out->wanRootKind == "cake" && out->ifbRootKind == "cake") out->modeGuess = QosMode::SimpleCake;
    else if (out->wanRootKind == "htb" && out->ifbRootKind == "htb") out->modeGuess = QosMode::HierarchicalHtb;
    else out->modeGuessKnown = false;

    clearActivePortRules(out);

    if (errorOut) errorOut->clear();
    return true;
}
