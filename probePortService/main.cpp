#include <QCoreApplication>
#include <QCommandLineParser>
#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QMap>
#include <QSet>
#include <QStringList>
#include <QTextStream>
#include <QTimer>
#include <QtGlobal>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <dirent.h>
#include <limits>
#include <sys/types.h>
#include <unistd.h>

namespace {

struct NetSocket {
    QString proto;        // tcp / tcp6 / udp / udp6
    QString family;       // ipv4 / ipv6
    QString state;        // LISTEN / ESTABLISHED / ...
    QString localAddress;
    quint16 localPort = 0;
    QString remoteAddress;
    quint16 remotePort = 0;
    quint64 inode = 0;

    bool isListening() const
    {
        return proto.startsWith("tcp") && state == "LISTEN";
    }
};

struct ProcessInfo {
    qint64 pid = -1;
    uint uid = 0;
    QString exePath;
    QString exeBase;
    QString comm;
    QString cmdline;
    QString friendlyName;
    QString kind;         // app / service / process
    QString identity;     // normalized grouping key
    QVector<quint64> socketInodes;
};

struct GroupInfo {
    QString id;
    QString friendlyName;
    QString kind;
    QString identity;
    QSet<QString> protocols;
    QSet<int> interestingPorts;
    QSet<int> listeningPorts;
    QSet<QString> executables;
    QSet<qint64> pids;
    int socketCount = 0;
    int connectionCount = 0;
};

struct Options {
    QString mode = "summary";   // summary | advanced
    QString format = "json";    // json | text
    QString scope = "user";     // user | all
    QString nameFilter;
    qint64 pidFilter = -1;
    bool includeServices = false;
    bool watch = false;
    int intervalMs = 1000;
};

QString readTextFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return QString::fromUtf8(f.readAll());
}

QByteArray readRawFile(const QString &path)
{
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly))
        return {};
    return f.readAll();
}

QString readLinkTarget(const QString &path)
{
    QByteArray encoded = QFile::encodeName(path);
    QByteArray buffer(4096, '\0');

    const ssize_t n = ::readlink(encoded.constData(), buffer.data(), static_cast<size_t>(buffer.size() - 1));
    if (n < 0)
        return {};

    buffer.resize(static_cast<int>(n));
    return QFile::decodeName(buffer);
}

bool isDigitsOnly(const QString &s)
{
    if (s.isEmpty())
        return false;

    for (const QChar ch : s) {
        if (!ch.isDigit())
            return false;
    }
    return true;
}

QString simplifyWhitespace(QString s)
{
    s.replace('\0', ' ');
    return s.simplified();
}

QString baseNameOfExec(const QString &execPath)
{
    if (execPath.isEmpty())
        return {};
    return QFileInfo(execPath).fileName().toLower();
}

QString titleCaseGuess(QString s)
{
    s.replace('-', ' ');
    s.replace('_', ' ');

    const QStringList parts = s.split(' ', Qt::SkipEmptyParts);
    QStringList out;
    for (QString part : parts) {
        if (!part.isEmpty())
            part[0] = part[0].toUpper();
        out << part;
    }
    return out.join(' ');
}

QString sha1Hex(const QString &s)
{
    return QString::fromLatin1(QCryptographicHash::hash(s.toUtf8(), QCryptographicHash::Sha1).toHex());
}

QString tcpStateFromHex(const QString &hex)
{
    static const QMap<QString, QString> map = {
        {"01", "ESTABLISHED"},
        {"02", "SYN_SENT"},
        {"03", "SYN_RECV"},
        {"04", "FIN_WAIT1"},
        {"05", "FIN_WAIT2"},
        {"06", "TIME_WAIT"},
        {"07", "CLOSE"},
        {"08", "CLOSE_WAIT"},
        {"09", "LAST_ACK"},
        {"0A", "LISTEN"},
        {"0B", "CLOSING"}
    };
    return map.value(hex.toUpper(), hex.toUpper());
}

QString decodeIpv4(const QString &hex)
{
    if (hex.size() != 8)
        return hex;

    QByteArray bytes = QByteArray::fromHex(hex.toLatin1());
    if (bytes.size() != 4)
        return hex;

    std::reverse(bytes.begin(), bytes.end());

    return QString("%1.%2.%3.%4")
        .arg(static_cast<unsigned char>(bytes[0]))
        .arg(static_cast<unsigned char>(bytes[1]))
        .arg(static_cast<unsigned char>(bytes[2]))
        .arg(static_cast<unsigned char>(bytes[3]));
}

QString decodeIpv6Loose(const QString &hex)
{
    if (hex.size() != 32)
        return hex;

    QStringList chunks;
    for (int i = 0; i < 32; i += 4)
        chunks << hex.mid(i, 4);

    return chunks.join(':').toLower();
}

bool parseEndpoint(const QString &field, bool ipv6, QString &addrOut, quint16 &portOut)
{
    const int colon = field.indexOf(':');
    if (colon < 0)
        return false;

    const QString addrHex = field.left(colon);
    const QString portHex = field.mid(colon + 1);

    bool okPort = false;
    const uint port = portHex.toUInt(&okPort, 16);
    if (!okPort)
        return false;

    portOut = static_cast<quint16>(port);
    addrOut = ipv6 ? decodeIpv6Loose(addrHex) : decodeIpv4(addrHex);
    return true;
}

uint readProcessUid(qint64 pid)
{
    const QString status = readTextFile(QString("/proc/%1/status").arg(pid));
    if (status.isEmpty())
        return std::numeric_limits<uint>::max();

    const QStringList lines = status.split('\n', Qt::SkipEmptyParts);
    for (const QString &line : lines) {
        if (!line.startsWith("Uid:"))
            continue;

        const QStringList parts = line.simplified().split(' ');
        if (parts.size() < 2)
            break;

        bool ok = false;
        const uint uid = parts[1].toUInt(&ok);
        if (ok)
            return uid;
        break;
    }

    return std::numeric_limits<uint>::max();
}

QHash<quint64, NetSocket> readProcNetTable(const QString &path,
                                           const QString &proto,
                                           const QString &family)
{
    QHash<quint64, NetSocket> out;
    const QString content = readTextFile(path);
    if (content.isEmpty())
        return out;

    const QStringList lines = content.split('\n', Qt::SkipEmptyParts);
    for (int i = 1; i < lines.size(); ++i) {
        const QString line = lines[i].simplified();
        if (line.isEmpty())
            continue;

        const QStringList cols = line.split(' ', Qt::SkipEmptyParts);
        if (cols.size() < 10)
            continue;

        NetSocket s;
        s.proto = proto;
        s.family = family;
        s.state = proto.startsWith("tcp") ? tcpStateFromHex(cols[3]) : "UNCONNECTED";

        if (!parseEndpoint(cols[1], family == "ipv6", s.localAddress, s.localPort))
            continue;
        if (!parseEndpoint(cols[2], family == "ipv6", s.remoteAddress, s.remotePort))
            continue;

        bool okInode = false;
        s.inode = cols[9].toULongLong(&okInode);
        if (!okInode)
            continue;

        out.insert(s.inode, s);
    }

    return out;
}

QHash<quint64, NetSocket> readAllSockets()
{
    QHash<quint64, NetSocket> all;

    auto merge = [&](const QHash<quint64, NetSocket> &part) {
        for (auto it = part.constBegin(); it != part.constEnd(); ++it)
            all.insert(it.key(), it.value());
    };

    merge(readProcNetTable("/proc/net/tcp",  "tcp",  "ipv4"));
    merge(readProcNetTable("/proc/net/tcp6", "tcp6", "ipv6"));
    merge(readProcNetTable("/proc/net/udp",  "udp",  "ipv4"));
    merge(readProcNetTable("/proc/net/udp6", "udp6", "ipv6"));

    return all;
}

struct DesktopDb {
    QHash<QString, QString> execToName;
    QHash<QString, QString> wmClassToName;
    QHash<QString, QString> fileBaseToName;

    static QString extractFirstExecToken(QString exec)
    {
        exec = exec.trimmed();

        if (exec.startsWith('"')) {
            const int end = exec.indexOf('"', 1);
            if (end > 1)
                return exec.mid(1, end - 1);
        }

        return exec.section(' ', 0, 0);
    }

    static DesktopDb load()
    {
        DesktopDb db;
        const QStringList dirs = {
            QDir::homePath() + "/.local/share/applications",
            "/usr/local/share/applications",
            "/usr/share/applications"
        };

        for (const QString &dirPath : dirs) {
            QDir dir(dirPath);
            if (!dir.exists())
                continue;

            QDirIterator it(dirPath,
                            QStringList() << "*.desktop",
                            QDir::Files,
                            QDirIterator::Subdirectories);

            while (it.hasNext()) {
                const QString path = it.next();
                QFile f(path);
                if (!f.open(QIODevice::ReadOnly | QIODevice::Text))
                    continue;

                QString name;
                QString exec;
                QString wmClass;
                bool hidden = false;
                bool inDesktopEntry = false;

                while (!f.atEnd()) {
                    const QString line = QString::fromUtf8(f.readLine()).trimmed();

                    if (line.startsWith('#') || line.isEmpty())
                        continue;

                    if (line.startsWith('[')) {
                        inDesktopEntry = (line == "[Desktop Entry]");
                        continue;
                    }

                    if (!inDesktopEntry)
                        continue;

                    const int eq = line.indexOf('=');
                    if (eq <= 0)
                        continue;

                    const QString key = line.left(eq).trimmed();
                    const QString value = line.mid(eq + 1).trimmed();

                    if (key == "Name" && name.isEmpty())
                        name = value;
                    else if (key == "Exec" && exec.isEmpty())
                        exec = value;
                    else if (key == "StartupWMClass" && wmClass.isEmpty())
                        wmClass = value;
                    else if ((key == "NoDisplay" || key == "Hidden")
                             && value.compare("true", Qt::CaseInsensitive) == 0)
                        hidden = true;
                }

                if (hidden || name.isEmpty())
                    continue;

                const QString fileBase = QFileInfo(path).baseName().toLower();
                db.fileBaseToName.insert(fileBase, name);

                if (!wmClass.isEmpty())
                    db.wmClassToName.insert(wmClass.toLower(), name);

                if (!exec.isEmpty()) {
                    QString token = extractFirstExecToken(exec);
                    token = QFileInfo(token).fileName().toLower();
                    token.remove('%');

                    if (!token.isEmpty())
                        db.execToName.insert(token, name);
                }
            }
        }

        return db;
    }

    QString resolve(const QString &exeBase,
                    const QString &comm,
                    const QString &cmdline) const
    {
        const QString exe = exeBase.toLower();
        const QString c = comm.toLower();
        const QString firstCmd =
            QFileInfo(cmdline.section(' ', 0, 0)).fileName().toLower();

        if (execToName.contains(exe))
            return execToName.value(exe);
        if (wmClassToName.contains(exe))
            return wmClassToName.value(exe);
        if (fileBaseToName.contains(exe))
            return fileBaseToName.value(exe);

        if (execToName.contains(c))
            return execToName.value(c);
        if (wmClassToName.contains(c))
            return wmClassToName.value(c);
        if (fileBaseToName.contains(c))
            return fileBaseToName.value(c);

        if (!firstCmd.isEmpty() && execToName.contains(firstCmd))
            return execToName.value(firstCmd);

        if (!exe.isEmpty())
            return titleCaseGuess(exe);
        if (!c.isEmpty())
            return titleCaseGuess(c);

        return "Unknown";
    }
};

QString inferKind(const ProcessInfo &p, uint currentUid, bool hasDesktopName)
{
    const QString exe = p.exePath.toLower();
    const QString cmd = p.cmdline.toLower();

    if (p.uid != currentUid)
        return "service";

    if (hasDesktopName)
        return "app";

    if (exe.contains("/lib/systemd") || exe.contains("/usr/lib") || exe.contains("/usr/sbin"))
        return "service";

    if (cmd.contains("daemon") || cmd.contains("service"))
        return "service";

    return "app";
}

bool matchesNameFilter(const ProcessInfo &p, const QString &filter)
{
    if (filter.isEmpty())
        return true;

    const Qt::CaseSensitivity cs = Qt::CaseInsensitive;
    return p.exeBase.contains(filter, cs)
           || p.comm.contains(filter, cs)
           || p.cmdline.contains(filter, cs)
           || p.friendlyName.contains(filter, cs)
           || p.identity.contains(filter, cs);
}

QVector<quint64> collectSocketInodesForPid(qint64 pid,
                                           const QHash<quint64, NetSocket> &socketMap)
{
    QVector<quint64> out;

    const QString fdDirPath = QString("/proc/%1/fd").arg(pid);
    const QByteArray fdDirBytes = QFile::encodeName(fdDirPath);

    DIR *dir = ::opendir(fdDirBytes.constData());
    if (!dir)
        return out;

    while (dirent *ent = ::readdir(dir)) {
        const char *name = ent->d_name;
        if (!name)
            continue;

        if (std::strcmp(name, ".") == 0 || std::strcmp(name, "..") == 0)
            continue;

        const QString fdPath = fdDirPath + "/" + QString::fromUtf8(name);
        const QString target = readLinkTarget(fdPath);

        if (!target.startsWith("socket:[") || !target.endsWith(']'))
            continue;

        const QString inodeText = target.mid(8, target.size() - 9);

        bool ok = false;
        const quint64 inode = inodeText.toULongLong(&ok);
        if (!ok)
            continue;

        if (socketMap.contains(inode))
            out.push_back(inode);
    }

    ::closedir(dir);

    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

QVector<ProcessInfo> collectProcesses(const Options &opt,
                                      const DesktopDb &desktopDb,
                                      const QHash<quint64, NetSocket> &socketMap)
{
    QVector<ProcessInfo> out;
    const uint currentUid = static_cast<uint>(::getuid());

    DIR *procDir = ::opendir("/proc");
    if (!procDir)
        return out;

    while (dirent *ent = ::readdir(procDir)) {
        const char *name = ent->d_name;
        if (!name)
            continue;

        const QString pidText = QString::fromUtf8(name);
        if (!isDigitsOnly(pidText))
            continue;

        bool okPid = false;
        const qint64 pid = pidText.toLongLong(&okPid);
        if (!okPid)
            continue;

        if (opt.pidFilter >= 0 && pid != opt.pidFilter)
            continue;

        ProcessInfo p;
        p.pid = pid;
        p.uid = readProcessUid(pid);

        if (p.uid == std::numeric_limits<uint>::max())
            continue;

        if (opt.scope == "user" && p.uid != currentUid)
            continue;

        p.exePath = readLinkTarget(QString("/proc/%1/exe").arg(pid));
        p.exeBase = baseNameOfExec(p.exePath);
        p.comm = readTextFile(QString("/proc/%1/comm").arg(pid)).trimmed();
        p.cmdline = simplifyWhitespace(QString::fromUtf8(
            readRawFile(QString("/proc/%1/cmdline").arg(pid))));

        const QString resolved = desktopDb.resolve(p.exeBase, p.comm, p.cmdline);
        const bool hasDesktopName =
            !resolved.isEmpty()
            && resolved != titleCaseGuess(p.exeBase)
            && resolved != titleCaseGuess(p.comm);

        p.friendlyName = resolved;
        p.kind = inferKind(p, currentUid, hasDesktopName);

        if (!opt.includeServices && opt.mode == "summary" && p.kind == "service")
            continue;

        p.identity = !p.friendlyName.isEmpty()
                         ? p.friendlyName.toLower()
                         : (!p.exeBase.isEmpty() ? p.exeBase : p.comm.toLower());

        if (p.identity.isEmpty())
            p.identity = QString("pid-%1").arg(pid);

        if (!matchesNameFilter(p, opt.nameFilter))
            continue;

        p.socketInodes = collectSocketInodesForPid(pid, socketMap);
        if (p.socketInodes.isEmpty())
            continue;

        out.push_back(p);
    }

    ::closedir(procDir);
    return out;
}

QJsonArray sortedIntArray(const QSet<int> &set)
{
    QList<int> vals = set.values();
    std::sort(vals.begin(), vals.end());

    QJsonArray arr;
    for (int v : vals)
        arr.append(v);
    return arr;
}

QJsonArray sortedStringArray(const QSet<QString> &set)
{
    QList<QString> vals = set.values();
    std::sort(vals.begin(), vals.end());

    QJsonArray arr;
    for (const QString &v : vals)
        arr.append(v);
    return arr;
}

QJsonArray sortedPidSampleArray(const QSet<qint64> &set, int maxCount = 3)
{
    QList<qint64> vals = set.values();
    std::sort(vals.begin(), vals.end());

    QJsonArray arr;
    for (int i = 0; i < vals.size() && i < maxCount; ++i)
        arr.append(static_cast<qint64>(vals[i]));
    return arr;
}

QJsonObject buildSummaryDocument(const QVector<ProcessInfo> &processes,
                                 const QHash<quint64, NetSocket> &socketMap)
{
    QHash<QString, GroupInfo> groups;

    for (const ProcessInfo &p : processes) {
        const QString groupKey = p.kind + "|" + p.identity;
        GroupInfo &g = groups[groupKey];

        if (g.id.isEmpty()) {
            g.id = sha1Hex(groupKey);
            g.friendlyName = p.friendlyName;
            g.kind = p.kind;
            g.identity = p.identity;
        }

        g.executables.insert(p.exePath);
        g.pids.insert(p.pid);

        for (quint64 inode : p.socketInodes) {
            if (!socketMap.contains(inode))
                continue;

            const NetSocket &s = socketMap.value(inode);
            g.protocols.insert(s.proto.startsWith("tcp") ? "tcp" : "udp");
            g.socketCount += 1;

            if (s.remotePort != 0)
                g.connectionCount += 1;

            if (s.isListening()) {
                g.listeningPorts.insert(static_cast<int>(s.localPort));
                g.interestingPorts.insert(static_cast<int>(s.localPort));
            }

            if (s.remotePort != 0) {
                g.interestingPorts.insert(static_cast<int>(s.remotePort));
            } else if (!s.isListening() && s.localPort != 0 && s.localPort <= 49151) {
                g.interestingPorts.insert(static_cast<int>(s.localPort));
            }
        }
    }

    QList<GroupInfo> list = groups.values();
    std::sort(list.begin(), list.end(), [](const GroupInfo &a, const GroupInfo &b) {
        if (a.kind != b.kind)
            return a.kind < b.kind;
        return a.friendlyName.toLower() < b.friendlyName.toLower();
    });

    QJsonArray arr;
    for (const GroupInfo &g : list) {
        QJsonObject o;
        o["id"] = g.id;
        o["friendly_name"] = g.friendlyName;
        o["kind"] = g.kind;
        o["identity"] = g.identity;
        o["process_count"] = static_cast<int>(g.pids.size());
        o["pid_samples"] = sortedPidSampleArray(g.pids);
        o["protocols"] = sortedStringArray(g.protocols);
        o["interesting_ports"] = sortedIntArray(g.interestingPorts);
        o["listening_ports"] = sortedIntArray(g.listeningPorts);
        o["connection_count"] = g.connectionCount;
        o["socket_count"] = g.socketCount;
        o["executables"] = sortedStringArray(g.executables);
        arr.append(o);
    }

    QJsonObject root;
    root["schema_version"] = 1;
    root["mode"] = "summary";
    root["timestamp_utc"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    root["groups"] = arr;
    return root;
}

QJsonObject buildAdvancedDocument(const QVector<ProcessInfo> &processes,
                                  const QHash<quint64, NetSocket> &socketMap)
{
    QJsonArray arr;

    for (const ProcessInfo &p : processes) {
        for (quint64 inode : p.socketInodes) {
            if (!socketMap.contains(inode))
                continue;

            const NetSocket &s = socketMap.value(inode);

            QJsonObject o;
            o["pid"] = static_cast<qint64>(p.pid);
            o["uid"] = static_cast<int>(p.uid);
            o["friendly_name"] = p.friendlyName;
            o["kind"] = p.kind;
            o["exe"] = p.exePath;
            o["comm"] = p.comm;
            o["cmdline"] = p.cmdline;
            o["proto"] = s.proto.startsWith("tcp") ? "tcp" : "udp";
            o["family"] = s.family;
            o["state"] = s.state;
            o["local_address"] = s.localAddress;
            o["local_port"] = static_cast<int>(s.localPort);
            o["remote_address"] = s.remoteAddress;
            o["remote_port"] = static_cast<int>(s.remotePort);
            o["inode"] = QString::number(s.inode);
            arr.append(o);
        }
    }

    QJsonObject root;
    root["schema_version"] = 1;
    root["mode"] = "advanced";
    root["timestamp_utc"] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    root["sockets"] = arr;
    return root;
}

QJsonObject collectSnapshot(const Options &opt, const DesktopDb &desktopDb)
{
    const auto socketMap = readAllSockets();
    const auto processes = collectProcesses(opt, desktopDb, socketMap);

    if (opt.mode == "advanced")
        return buildAdvancedDocument(processes, socketMap);

    return buildSummaryDocument(processes, socketMap);
}

QString renderText(const QJsonObject &doc)
{
    QString out;
    QTextStream ts(&out);

    const QString mode = doc.value("mode").toString();
    ts << "mode: " << mode << '\n';
    ts << "timestamp_utc: " << doc.value("timestamp_utc").toString() << '\n';

    if (mode == "summary") {
        const QJsonArray groups = doc.value("groups").toArray();

        for (const QJsonValue &v : groups) {
            const QJsonObject g = v.toObject();

            ts << '\n';
            ts << g.value("friendly_name").toString()
               << " [" << g.value("kind").toString() << "]\n";

            ts << "  interesting_ports: ";
            const QJsonArray ports = g.value("interesting_ports").toArray();
            for (int i = 0; i < ports.size(); ++i) {
                if (i)
                    ts << ", ";
                ts << ports[i].toInt();
            }
            ts << '\n';

            ts << "  process_count: " << g.value("process_count").toInt() << '\n';
            ts << "  socket_count: " << g.value("socket_count").toInt() << '\n';
        }
    } else {
        const QJsonArray sockets = doc.value("sockets").toArray();

        for (const QJsonValue &v : sockets) {
            const QJsonObject s = v.toObject();
            ts << s.value("pid").toInt() << ' '
               << s.value("friendly_name").toString() << ' '
               << s.value("proto").toString() << ' '
               << s.value("state").toString() << ' '
               << s.value("local_address").toString() << ':'
               << s.value("local_port").toInt()
               << " -> "
               << s.value("remote_address").toString() << ':'
               << s.value("remote_port").toInt()
               << '\n';
        }
    }

    return out;
}

bool parseOptions(QCoreApplication &app, Options &opt, QString &error)
{
    QCommandLineParser parser;
    parser.setApplicationDescription("Qt CLI helper for user-friendly app-to-port discovery on Linux");
    parser.addHelpOption();
    parser.addVersionOption();

    QCommandLineOption modeOpt({"m", "mode"}, "Mode: summary or advanced", "mode", "summary");
    QCommandLineOption formatOpt({"f", "format"}, "Output format: json or text", "format", "json");
    QCommandLineOption scopeOpt({"s", "scope"}, "Scope: user or all", "scope", "user");
    QCommandLineOption nameOpt({"n", "name"}, "Filter by app/process name substring", "name");
    QCommandLineOption pidOpt({"p", "pid"}, "Filter by PID", "pid");
    QCommandLineOption includeServicesOpt("include-services", "Include services in summary mode");
    QCommandLineOption watchOpt("watch", "Watch and emit a new snapshot when the result changes");
    QCommandLineOption intervalOpt({"i", "interval"}, "Polling interval in milliseconds for watch mode", "ms", "1000");

    parser.addOption(modeOpt);
    parser.addOption(formatOpt);
    parser.addOption(scopeOpt);
    parser.addOption(nameOpt);
    parser.addOption(pidOpt);
    parser.addOption(includeServicesOpt);
    parser.addOption(watchOpt);
    parser.addOption(intervalOpt);

    if (!parser.parse(app.arguments())) {
        error = parser.errorText();
        return false;
    }

    if (parser.isSet("help"))
        parser.showHelp(0);
    if (parser.isSet("version"))
        parser.showVersion();

    opt.mode = parser.value(modeOpt).trimmed().toLower();
    opt.format = parser.value(formatOpt).trimmed().toLower();
    opt.scope = parser.value(scopeOpt).trimmed().toLower();
    opt.nameFilter = parser.value(nameOpt).trimmed();
    opt.includeServices = parser.isSet(includeServicesOpt);
    opt.watch = parser.isSet(watchOpt);

    bool okInterval = false;
    opt.intervalMs = parser.value(intervalOpt).toInt(&okInterval);
    if (!okInterval || opt.intervalMs < 100)
        opt.intervalMs = 1000;

    if (parser.isSet(pidOpt)) {
        bool okPid = false;
        opt.pidFilter = parser.value(pidOpt).toLongLong(&okPid);
        if (!okPid || opt.pidFilter < 0) {
            error = "Invalid PID";
            return false;
        }
    }

    if (opt.mode != "summary" && opt.mode != "advanced") {
        error = "--mode must be summary or advanced";
        return false;
    }

    if (opt.format != "json" && opt.format != "text") {
        error = "--format must be json or text";
        return false;
    }

    if (opt.scope != "user" && opt.scope != "all") {
        error = "--scope must be user or all";
        return false;
    }

    return true;
}

void writeSnapshot(const QJsonObject &doc, const QString &format, bool compactJson = false)
{
    QTextStream ts(stdout);

    if (format == "text") {
        ts << renderText(doc);
    } else {
        const QJsonDocument j(doc);
        ts << QString::fromUtf8(
            j.toJson(compactJson ? QJsonDocument::Compact : QJsonDocument::Indented)
            );
        if (compactJson)
            ts << '\n';
    }

    ts.flush();
}

} // namespace

int main(int argc, char *argv[])
{
    QCoreApplication app(argc, argv);
    app.setApplicationName("probePortService");
    app.setApplicationVersion("0.1.0");

    Options opt;
    QString error;

    if (!parseOptions(app, opt, error)) {
        QTextStream(stderr) << "error: " << error << '\n';
        return 2;
    }

    const DesktopDb desktopDb = DesktopDb::load();

    if (!opt.watch) {
        const QJsonObject doc = collectSnapshot(opt, desktopDb);
        writeSnapshot(doc, opt.format, false);
        return 0;
    }

    QByteArray lastHash;
    int generation = 0;

    auto emitIfChanged = [&]() {
        const QJsonObject data = collectSnapshot(opt, desktopDb);

        QJsonObject stable = data;
        stable.remove("timestamp_utc");

        const QJsonDocument stableDoc(stable);
        const QByteArray compact = stableDoc.toJson(QJsonDocument::Compact);
        const QByteArray hash = QCryptographicHash::hash(compact, QCryptographicHash::Sha1);

        if (hash == lastHash)
            return;

        lastHash = hash;
        ++generation;

        if (opt.format == "text") {
            QTextStream ts(stdout);
            ts << "--- snapshot " << generation << " ---\n";
            ts << renderText(data);
            ts.flush();
            return;
        }

        QJsonObject envelope;
        envelope["event"] = "snapshot";
        envelope["generation"] = generation;
        envelope["data"] = data;
        writeSnapshot(envelope, "json", true);
    };

    emitIfChanged();

    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &app, emitIfChanged);
    timer.start(opt.intervalMs);

    return app.exec();
}
