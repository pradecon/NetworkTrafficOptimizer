#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QHash>
#include <QList>
#include <QPoint>
#include <QString>
#include <QStringList>
#include <QVector>

#include "db.h"

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

class QListWidgetItem;
class QAbstractButton;
class QEvent;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

protected:
    void changeEvent(QEvent *event) override;

private:
    struct ProbeAppEntry {
        QString friendlyName;
        QString kind;
        QStringList protocols;
        QVector<int> interestingPorts;
        QVector<qint64> pids;
    };

    struct ProbeSocketEntry {
        QString friendlyName;
        qint64 pid = -1;
        QString proto;
        QString state;
        QString localAddress;
        int localPort = 0;
        QString remoteAddress;
        int remotePort = 0;
    };

    Ui::MainWindow *ui = nullptr;
    Db db_;

    QString selectedProfileName_;
    int selectedProfileId_ = -1;
    QString selectedMode_; // "gaming" | "download" | "htb"

    QHash<QString, ProbeAppEntry> probeApps_;
    QVector<ProbeSocketEntry> probeSockets_;

    void logLine(const QString &s);
    void refreshUiState();
    void applySystemThemeStyleSheet();

    void setupModeButtons();
    void setupHtbTable();
    void setupProbeUi();

    void loadProfilesFromDb();
    void selectProfileById(int profileId);

    void onProfileItemSelected(QListWidgetItem *current, QListWidgetItem *previous);
    void showProfileContextMenu(const QPoint &pos);

    void loadModeForCurrentProfile();
    void setModeForCurrentProfile(const QString &modeKey);
    void onModeSelected(QAbstractButton *btn);

    bool canDeleteCurrentProfile() const;
    void deleteCurrentProfile();

    QByteArray pickIconPngBytes();
    bool setCurrentProfileIconFromDialog();
    void clearCurrentProfileIcon();
    void reloadCurrentProfileVisual();

    QVector<HtbRule> readHtbRulesFromUi() const;
    void writeHtbRulesToUi(const QVector<HtbRule> &rules);
    void saveHtbFromUiToDb();
    void loadHtbFromDbToUi();

    void htbAddRow();
    void htbRemoveSelectedRow();
    void htbClearRows();
    QString buildPortsStringFromTable() const;

    void runNetOpHelperPkexec(const QStringList &args);

    QString resolveProbePortServicePath() const;
    bool runProbeProcess(const QStringList &args, QByteArray &stdoutData, QByteArray &stderrData) const;
    void refreshProbeData();
    void populateDetectedAppsList();
    QVector<HtbRule> buildDetectedRulesForApp(const QString &friendlyName,
                                              const QString &priority) const;
    bool shouldIgnoreDetectedPort(const ProbeSocketEntry &socket,
                                  int chosenPort,
                                  bool fromLocalPort) const;
    void importSelectedDetectedApp();
    void updateDetectedAppStatus();
    bool blockDetectedApp(const QString &friendlyName);
    bool unblockDetectedApp(const QString &friendlyName);

    void showHtbRulesPopup();
    void showAppPortImportPopup();
    void showAppBlockerPopup();
    void updateHtbRulesSummary();
    int appendDetectedRulesForApp(const QString &friendlyName,
                                  const QString &priority);
};

#endif // MAINWINDOW_H
