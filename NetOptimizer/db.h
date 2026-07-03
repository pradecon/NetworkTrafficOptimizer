#ifndef DB_H
#define DB_H

#include <QString>
#include <QList>
#include <QVector>
#include <QByteArray>

struct Profile {
    int id = -1;
    QString name;
    QByteArray iconPng;
};

struct HtbRule {
    QString proto;
    int port = 0;
    QString prio;
    int sort = 0;
};

class Db
{
public:
    bool openOrCreate(const QString &dbPath);
    void close();

    QList<Profile> getProfiles() const;
    int addProfile(const QString &name, const QByteArray &iconPng = {});
    bool deleteProfile(int profileId);

    int getLastProfileId() const;
    bool setLastProfileId(int profileId);

    QString getLastMode(int profileId) const;
    bool setLastMode(int profileId, const QString &modeKey);

    QList<HtbRule> getHtbRules(int profileId) const;
    bool replaceHtbRules(int profileId, const QList<HtbRule> &rules);

    QByteArray getProfileIconData(int profileId) const;
    bool setProfileIconData(int profileId, const QByteArray &pngBytes);
    bool clearProfileIcon(int profileId);

private:
    bool execSchema() const;
};

#endif // DB_H
