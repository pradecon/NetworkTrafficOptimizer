#include "db.h"

#include <QMetaType>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QVariant>

static QString connName() { return "netoptimizer_conn"; }

bool Db::openOrCreate(const QString &dbPath)
{
    if (QSqlDatabase::contains(connName())) {
        auto db = QSqlDatabase::database(connName());
        if (db.isOpen()) return true;
        db.setDatabaseName(dbPath);
        if (!db.open()) return false;

        QSqlQuery q(db);
        q.exec("PRAGMA foreign_keys=ON;");
        return execSchema();
    }

    auto db = QSqlDatabase::addDatabase("QSQLITE", connName());
    db.setDatabaseName(dbPath);
    if (!db.open()) return false;

    QSqlQuery q(db);
    q.exec("PRAGMA foreign_keys=ON;");
    return execSchema();
}

void Db::close()
{
    if (!QSqlDatabase::contains(connName())) return;

    {
        auto db = QSqlDatabase::database(connName());
        db.close();
    }

    QSqlDatabase::removeDatabase(connName());
}

bool Db::execSchema() const
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    if (!q.exec(R"SQL(
        CREATE TABLE IF NOT EXISTS profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE
        );
    )SQL")) return false;

    // Migration: add icon_png column if it does not exist yet
    if (!q.exec("PRAGMA table_info(profiles);")) return false;

    bool hasIconColumn = false;
    while (q.next()) {
        const QString colName = q.value(1).toString();
        if (colName == "icon_png") {
            hasIconColumn = true;
            break;
        }
    }

    if (!hasIconColumn) {
        if (!q.exec("ALTER TABLE profiles ADD COLUMN icon_png BLOB;"))
            return false;
    }

    if (!q.exec(R"SQL(
        CREATE TABLE IF NOT EXISTS app_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            last_profile_id INTEGER,
            FOREIGN KEY(last_profile_id) REFERENCES profiles(id) ON DELETE SET NULL
        );
    )SQL")) return false;

    if (!q.exec(R"SQL(
        INSERT OR IGNORE INTO app_state (id, last_profile_id) VALUES (1, NULL);
    )SQL")) return false;

    if (!q.exec(R"SQL(
        CREATE TABLE IF NOT EXISTS profile_state (
            profile_id INTEGER PRIMARY KEY,
            last_mode TEXT,
            FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
        );
    )SQL")) return false;

    if (!q.exec(R"SQL(
        CREATE TABLE IF NOT EXISTS htb_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profile_id INTEGER NOT NULL,
            sort INTEGER NOT NULL,
            proto TEXT NOT NULL,
            port INTEGER NOT NULL,
            prio TEXT NOT NULL,
            FOREIGN KEY(profile_id) REFERENCES profiles(id) ON DELETE CASCADE
        );
    )SQL")) return false;

    // Ensure Global exists
    q.prepare("INSERT OR IGNORE INTO profiles(name) VALUES(?)");
    q.addBindValue("Global");
    if (!q.exec()) return false;

    return true;
}

QList<Profile> Db::getProfiles() const
{
    QList<Profile> out;
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.exec("SELECT id, name, icon_png "
           "FROM profiles "
           "ORDER BY CASE WHEN name='Global' THEN 0 ELSE 1 END, name ASC;");

    while (q.next()) {
        Profile p;
        p.id = q.value(0).toInt();
        p.name = q.value(1).toString();
        p.iconPng = q.value(2).toByteArray();
        out.push_back(p);
    }
    return out;
}

int Db::addProfile(const QString &name, const QByteArray &iconPng)
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("INSERT INTO profiles(name, icon_png) VALUES(?, ?)");
    q.addBindValue(name);

    if (iconPng.isEmpty())
        q.addBindValue(QVariant(QMetaType::fromType<QByteArray>()));
    else
        q.addBindValue(iconPng);

    if (!q.exec()) return -1;
    return q.lastInsertId().toInt();
}

bool Db::deleteProfile(int profileId)
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("SELECT name FROM profiles WHERE id=?");
    q.addBindValue(profileId);
    if (!q.exec() || !q.next()) return false;

    if (q.value(0).toString() == "Global") return false;

    q.prepare("DELETE FROM profiles WHERE id=?");
    q.addBindValue(profileId);
    return q.exec();
}

int Db::getLastProfileId() const
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    if (!q.exec("SELECT last_profile_id FROM app_state WHERE id=1;")) return -1;
    if (!q.next()) return -1;
    if (q.value(0).isNull()) return -1;
    return q.value(0).toInt();
}

bool Db::setLastProfileId(int profileId)
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("UPDATE app_state SET last_profile_id=? WHERE id=1;");
    if (profileId <= 0)
        q.addBindValue(QVariant());   // SQL NULL
    else
        q.addBindValue(profileId);

    return q.exec();
}

QString Db::getLastMode(int profileId) const
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("SELECT last_mode FROM profile_state WHERE profile_id=?;");
    q.addBindValue(profileId);
    if (!q.exec()) return {};
    if (!q.next()) return {};
    return q.value(0).toString();
}

bool Db::setLastMode(int profileId, const QString &modeKey)
{
    if (profileId <= 0) return false;
    if (modeKey != "gaming" && modeKey != "download" && modeKey != "htb")
        return false;

    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare(R"SQL(
        INSERT INTO profile_state(profile_id, last_mode)
        VALUES(?, ?)
        ON CONFLICT(profile_id) DO UPDATE SET last_mode=excluded.last_mode;
    )SQL");
    q.addBindValue(profileId);
    q.addBindValue(modeKey);

    return q.exec();
}

QList<HtbRule> Db::getHtbRules(int profileId) const
{
    QList<HtbRule> out;
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("SELECT proto, port, prio, sort "
              "FROM htb_rules "
              "WHERE profile_id=? "
              "ORDER BY sort ASC, id ASC;");
    q.addBindValue(profileId);
    if (!q.exec()) return out;

    while (q.next()) {
        HtbRule r;
        r.proto = q.value(0).toString();
        r.port  = q.value(1).toInt();
        r.prio  = q.value(2).toString();
        r.sort  = q.value(3).toInt();
        out.push_back(r);
    }
    return out;
}

bool Db::replaceHtbRules(int profileId, const QList<HtbRule> &rules)
{
    auto db = QSqlDatabase::database(connName());
    if (!db.transaction()) return false;

    QSqlQuery q(db);
    q.prepare("DELETE FROM htb_rules WHERE profile_id=?;");
    q.addBindValue(profileId);
    if (!q.exec()) {
        db.rollback();
        return false;
    }

    QSqlQuery ins(db);
    ins.prepare("INSERT INTO htb_rules(profile_id, sort, proto, port, prio) VALUES(?,?,?,?,?);");

    int sort = 0;
    for (const auto &r : rules) {
        ins.bindValue(0, profileId);
        ins.bindValue(1, sort++);
        ins.bindValue(2, r.proto);
        ins.bindValue(3, r.port);
        ins.bindValue(4, r.prio);

        if (!ins.exec()) {
            db.rollback();
            return false;
        }
    }

    return db.commit();
}

QByteArray Db::getProfileIconData(int profileId) const
{
    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("SELECT icon_png FROM profiles WHERE id=?;");
    q.addBindValue(profileId);
    if (!q.exec()) return {};
    if (!q.next()) return {};
    return q.value(0).toByteArray();
}

bool Db::setProfileIconData(int profileId, const QByteArray &pngBytes)
{
    if (profileId <= 0) return false;

    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("UPDATE profiles SET icon_png=? WHERE id=?;");
    q.addBindValue(pngBytes);
    q.addBindValue(profileId);
    return q.exec();
}

bool Db::clearProfileIcon(int profileId)
{
    if (profileId <= 0) return false;

    auto db = QSqlDatabase::database(connName());
    QSqlQuery q(db);

    q.prepare("UPDATE profiles SET icon_png=NULL WHERE id=?;");
    q.addBindValue(profileId);
    return q.exec();
}
