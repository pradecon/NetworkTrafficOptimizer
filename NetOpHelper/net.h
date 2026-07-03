// net.h - NetOpHelper (libnl-only backend)
// Public API + shared structs/enums used by net.cpp and the CLI/GUI.
//
// Notes:
// - This header is intentionally Qt-friendly (QString/QList).
// - No libnl headers here (keep compile times sane).
// - Units:
//     * downMbit/upMbit: Mbit/s (decimal)
//

#pragma once

#include <QString>
#include <QList>
#include <QtGlobal>

// ----------------------------
// High-level modes / presets
// ----------------------------
enum class QosPreset {
    LatencyGaming = 0,
    Balanced      = 1,
    DownloadMax   = 2
};

enum class QosMode {
    SimpleCake       = 0, // CAKE root on WAN + IFB
    HierarchicalHtb  = 1  // HTB root + classes + fq_codel leaves + optional flower rules
};

// Your CLI uses names like "high/normal/bulk"
enum class QosClass {
    High   = 0,
    Normal = 1,
    Bulk   = 2
};

enum class L4Proto {
    TCP = 0,
    UDP = 1
};

// ----------------------------
// User config (apply/clear)
// ----------------------------
struct QosConfig {
    // Interface names
    QString wanIf;                 // "default" is allowed; will be resolved by net.cpp
    QString ifbIf = "ifb0";        // IFB device name for ingress redirect/shaping

    // Target bandwidth caps (Mbit/s, decimal)
    double downMbit = 0.0;         // download shaping (IFB)
    double upMbit   = 0.0;         // upload shaping (WAN egress)

    // Behavior
    QosPreset preset = QosPreset::Balanced;
    QosMode   mode   = QosMode::HierarchicalHtb;

    // If true, net.cpp calls modprobe for needed modules (ifb, sch_ingress, cls_flower, etc.)
    bool autoLoadKernelModules = true;

    // HTB class weights (percentages, total must be 100 when provided).
    // Defaults match your old behavior (10/80/10).
    bool weightsProvided = false;
    int highPct   = 10;
    int normalPct = 80;
    int bulkPct   = 10;
};

// ----------------------------
// Classification rules
// ----------------------------
struct PortRule {
    L4Proto proto = L4Proto::UDP;
    quint16 port  = 0;            // 1..65535
    QosClass cls  = QosClass::Normal;
};

// ----------------------------
// Status / debugging
// ----------------------------
struct QosStatus {
    // Resolved interface names
    QString resolvedWanIf;
    QString resolvedIfbIf;

    // Basic presence flags
    bool ifbPresent        = false;
    bool ingressInstalled  = false;
    bool redirectToIfb     = false;   // currently false (you’re not parsing actions yet)

    // Root qdisc detection (cheap heuristics)
    bool qosActiveWan      = false;
    bool qosActiveIfb      = false;
    bool wanRootPresent    = false;
    bool ifbRootPresent    = false;
    QString wanRootKind;             // "cake" / "htb" / ""
    QString ifbRootKind;             // "cake" / "htb" / ""

    // Guessing
    bool modeGuessKnown    = false;
    QosMode modeGuess      = QosMode::HierarchicalHtb;

    bool presetGuessKnown  = false;
    QosPreset presetGuess  = QosPreset::Balanced;

    // Raw netlink dumps (human readable, used by your CLI --status output)
    QString wanQdiscRaw;
    QString ifbQdiscRaw;

    QString wanClassRaw;
    QString ifbClassRaw;

    QString wanIngressFilterRaw;     // NOTE: name kept for compatibility with your output
    QString ifbClassFilterRaw;

    // Optional: if you later parse filters into active rules
    QList<PortRule> wanActivePortRules;
    QList<PortRule> ifbActivePortRules;
};

// ----------------------------
// Public API
// ----------------------------

// Module helper (kept so you can auto-load sch_ingress/cls_flower/act_mirred/ifb/etc.)
bool ensureKernelModuleLoaded(const QString& moduleName, QString* errorOut);

// Resolves "default" WAN interface using netlink route dump.
// If successful, writes the interface name (e.g. "eth0", "wlan0") into outIfname.
bool resolveDefaultWanInterface(QString* outIfname, QString* errorOut);

// Deletes root qdisc(s) and ingress qdisc(s) on WAN/IFB (best-effort).
bool clearQos(const QosConfig& cfg, QString* errorOut);

// Applies QoS according to cfg + portRules.
bool applyQos(const QosConfig& cfg, const QList<PortRule>& portRules, QString* errorOut);

// Dumps/guesses current QoS state via netlink dumps (qdisc/class/filter).
bool queryQosStatus(const QosConfig& cfg, QosStatus* out, QString* errorOut);
