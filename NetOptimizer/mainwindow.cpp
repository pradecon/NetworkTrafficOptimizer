#include "mainwindow.h"
#include "ui_mainwindow.h"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QApplication>
#include <QBuffer>
#include <QButtonGroup>
#include <QColor>
#include <QComboBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QEvent>
#include <QGuiApplication>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QPalette>
#include <QPainter>
#include <QPen>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QListWidgetItem>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSet>
#include <QStandardPaths>
#include <QFormLayout>
#include <QSplitter>
#include <QSpinBox>
#include <QStyleHints>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>
#include <QtGlobal>

#include <algorithm>
#include <functional>

static const char* NETOPHELPER_PATH =
    "/home/mfcan/NetOpHelper/build/Desktop-Debug/NetOpHelper";

static const char* PROBEPORTSERVICE_PATH =
    "/home/mfcan/probePortService/build/Desktop-Debug/probePortService";


static QComboBox* makeProtoCombo(QWidget *parent, const QString &value = QString())
{
    auto *combo = new QComboBox(parent);
    combo->addItems({"udp", "tcp"});
    if (!value.isEmpty())
        combo->setCurrentText(value.toLower());
    return combo;
}

static QComboBox* makePriorityCombo(QWidget *parent, const QString &value = QString())
{
    auto *combo = new QComboBox(parent);
    combo->addItems({"high", "normal", "bulk"});
    combo->setMinimumContentsLength(7);
    combo->setMinimumWidth(96);
    combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    if (!value.isEmpty())
        combo->setCurrentText(value.toLower());
    return combo;
}

static void appendUniquePid(QVector<qint64> *pids, qint64 pid)
{
    if (!pids || pid <= 1 || pids->contains(pid))
        return;
    pids->push_back(pid);
}

static QString pidsToCsv(QVector<qint64> pids)
{
    std::sort(pids.begin(), pids.end());
    QStringList parts;
    for (qint64 pid : pids)
        parts << QString::number(pid);
    return parts.join(',');
}

static void configureHtbEditorTable(QTableWidget *table)
{
    table->setColumnCount(3);
    table->setHorizontalHeaderLabels({"Proto", "Port", "Class"});
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::SingleSelection);
    table->setAlternatingRowColors(true);
    table->verticalHeader()->setVisible(false);
    table->verticalHeader()->setDefaultSectionSize(38);
    table->horizontalHeader()->setDefaultAlignment(Qt::AlignCenter);
    table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Fixed);
    table->setColumnWidth(2, 118);
}

static void addHtbEditorRow(QTableWidget *table, const HtbRule &rule)
{
    const int row = table->rowCount();
    table->insertRow(row);

    auto *proto = makeProtoCombo(table, rule.proto.isEmpty() ? QStringLiteral("udp") : rule.proto);
    table->setCellWidget(row, 0, proto);

    auto *portItem = new QTableWidgetItem(rule.port > 0 ? QString::number(rule.port) : QStringLiteral("27015"));
    portItem->setTextAlignment(Qt::AlignCenter);
    table->setItem(row, 1, portItem);

    auto *prio = makePriorityCombo(table, rule.prio.isEmpty() ? QStringLiteral("high") : rule.prio);
    table->setCellWidget(row, 2, prio);

    table->setCurrentCell(row, 1);
}

static QVector<HtbRule> rulesFromEditorTable(QTableWidget *table)
{
    QVector<HtbRule> rules;
    QSet<QString> seen;

    for (int r = 0; r < table->rowCount(); ++r) {
        auto *protoCb = qobject_cast<QComboBox*>(table->cellWidget(r, 0));
        auto *prioCb = qobject_cast<QComboBox*>(table->cellWidget(r, 2));
        auto *portIt = table->item(r, 1);

        if (!protoCb || !prioCb || !portIt)
            continue;

        bool ok = false;
        const int port = portIt->text().trimmed().toInt(&ok);
        if (!ok || port < 1 || port > 65535)
            continue;

        HtbRule rule;
        rule.proto = protoCb->currentText().trimmed().toLower();
        rule.port = port;
        rule.prio = prioCb->currentText().trimmed().toLower();

        const QString key = rule.proto + ':' + QString::number(rule.port);
        if (seen.contains(key))
            continue;

        seen.insert(key);
        rules.push_back(rule);
    }

    return rules;
}

static void writeRulesToEditorTable(QTableWidget *table, const QVector<HtbRule> &rules)
{
    table->setRowCount(0);
    for (const HtbRule &rule : rules)
        addHtbEditorRow(table, rule);
}


namespace {
struct UiTheme {
    QString window;
    QString panel;
    QString panelRaised;
    QString field;
    QString fieldAlt;
    QString border;
    QString borderSoft;
    QString text;
    QString mutedText;
    QString titleText;
    QString hover;
    QString pressed;
    QString accent;
    QString accentHover;
    QString accentPressed;
    QString selection;
    QString success;
    QString successHover;
    QString clearButton;
    QString importButton;
    QString menuSeparator;
    QString disabledText;
    QString disabledBg;
    QString tableGrid;
};

static bool appPrefersDarkTheme()
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    const Qt::ColorScheme scheme = QGuiApplication::styleHints()->colorScheme();
    if (scheme == Qt::ColorScheme::Dark)
        return true;
    if (scheme == Qt::ColorScheme::Light)
        return false;
#endif

    const QColor window = qApp->palette().color(QPalette::Window);
    return window.lightness() < 128;
}

static UiTheme makeUiTheme(bool dark)
{
    if (dark) {
        return {
            "#111821", // window
            "#1c2531", // panel
            "#243044", // panelRaised
            "#151d27", // field
            "#202b3a", // fieldAlt
            "#415069", // border
            "#303d50", // borderSoft
            "#edf3fb", // text
            "#b6c2d1", // mutedText
            "#f7faff", // titleText
            "#2b384b", // hover
            "#1a2330", // pressed
            "#6ea8ff", // accent
            "#83b6ff", // accentHover
            "#578fe8", // accentPressed
            "#557fc8", // selection
            "#2fa66d", // success
            "#39bf7d", // successHover
            "#313e51", // clearButton
            "#314a73", // importButton
            "#3a465a", // menuSeparator
            "#8f9bad", // disabledText
            "#202838", // disabledBg
            "#354256"  // tableGrid
        };
    }

    return {
        "#f3f6fb", // window
        "#ffffff", // panel
        "#f7faff", // panelRaised
        "#eef3f8", // field
        "#f5f8fc", // fieldAlt
        "#c3cedd", // border
        "#d8e0ea", // borderSoft
        "#182231", // text
        "#5f6f84", // mutedText
        "#101828", // titleText
        "#e4ebf5", // hover
        "#d8e2ef", // pressed
        "#2563eb", // accent
        "#1d4ed8", // accentHover
        "#1e40af", // accentPressed
        "#bfdbfe", // selection
        "#16834f", // success
        "#0f9f5d", // successHover
        "#e7edf5", // clearButton
        "#dbeafe", // importButton
        "#d8e0ea", // menuSeparator
        "#8995a6", // disabledText
        "#edf1f6", // disabledBg
        "#d7e0eb"  // tableGrid
    };
}

static QString netOptimizerStyleSheet(const UiTheme &t)
{
    return QString(R"(
        QWidget {
            background-color: %1;
            color: %8;
            font-size: 13px;
        }

        QMainWindow,
        QWidget#centralwidget {
            background-color: %1;
        }

        QFrame#sidebarFrame,
        QFrame#contentFrame,
        QDialog,
        QGroupBox {
            background-color: %2;
            border: 1px solid %6;
            border-radius: 14px;
        }

        QFrame#contentFrame {
            background-color: %3;
        }

        QLabel {
            background: transparent;
            color: %8;
        }

        QLabel#sidebarTitleLabel,
        QLabel#selectedProfileLabel {
            color: %10;
        }

        QLabel#sidebarSubtitleLabel,
        QLabel#selectedSummaryLabel,
        QLabel#lblProbeStatus,
        QLabel#lblHtbRulesSummary,
        QLabel#lblAdvancedHint {
            color: %9;
        }

        QGroupBox {
            margin-top: 12px;
        }

        QGroupBox::title {
            subcontrol-origin: margin;
            left: 12px;
            padding: 0 6px;
            color: %10;
            font-weight: bold;
            background-color: %2;
        }

        QListWidget {
            background-color: %4;
            border: 1px solid %7;
            border-radius: 10px;
            padding: 6px;
            outline: none;
        }

        QListWidget::item {
            padding: 8px 10px;
            margin: 2px;
            border-radius: 8px;
            color: %8;
        }

        QListWidget::item:selected,
        QListWidget::item:selected:hover {
            background-color: %14;
            color: white;
        }

        QListWidget::item:hover {
            background-color: %11;
        }

        QPushButton,
        QToolButton,
        QComboBox,
        QSpinBox {
            background-color: %5;
            border: 1px solid %6;
            border-radius: 10px;
            padding: 8px 12px;
            color: %8;
        }

        QPushButton:hover,
        QToolButton:hover,
        QComboBox:hover,
        QSpinBox:hover {
            background-color: %11;
            border-color: %13;
        }

        QPushButton:pressed,
        QToolButton:pressed {
            background-color: %12;
        }

        QPushButton:focus,
        QToolButton:focus,
        QComboBox:focus,
        QSpinBox:focus,
        QListWidget:focus,
        QTableWidget:focus,
        QPlainTextEdit:focus {
            border-color: %13;
        }

        QPushButton:checked,
        QToolButton:checked {
            background-color: %13;
            border-color: %13;
            color: white;
            font-weight: bold;
        }

        QPushButton:checked:hover,
        QToolButton:checked:hover {
            background-color: %14;
            border-color: %14;
            color: white;
        }

        QPushButton:disabled,
        QToolButton:disabled,
        QComboBox:disabled,
        QSpinBox:disabled {
            color: %21;
            background-color: %22;
            border-color: %7;
        }

        QPushButton#btnApply {
            background-color: %16;
            border-color: %16;
            color: white;
            font-weight: bold;
        }

        QPushButton#btnApply:hover {
            background-color: %17;
            border-color: %17;
        }

        QPushButton#btnClear {
            background-color: %18;
        }

        QPushButton#btnOpenHtbRules,
        QPushButton#btnOpenAppImport {
            min-height: 44px;
            font-weight: bold;
        }

        QPushButton#btnOpenAppImport {
            background-color: %19;
            border-color: %13;
        }

        QTableWidget {
            background-color: %4;
            alternate-background-color: %5;
            border: 1px solid %7;
            border-radius: 10px;
            gridline-color: %23;
            color: %8;
        }

        QTableWidget::item {
            color: %8;
            padding: 4px;
        }

        QTableWidget::item:selected {
            background-color: %15;
            color: %8;
        }

        QTableWidget QComboBox {
            background-color: %5;
            border: 1px solid %6;
            border-radius: 8px;
            padding: 2px 6px;
            min-height: 24px;
            margin: 2px;
        }

        QTableWidget QComboBox:hover {
            background-color: %11;
            border-color: %13;
        }

        QTableWidget QComboBox::drop-down,
        QComboBox::drop-down {
            border: none;
            width: 18px;
        }

        QHeaderView::section {
            background-color: %5;
            color: %10;
            border: none;
            border-bottom: 1px solid %7;
            padding: 8px;
            font-weight: bold;
        }

        QPlainTextEdit {
            background-color: %4;
            border: 1px solid %7;
            border-radius: 10px;
            selection-background-color: %15;
            color: %8;
            padding: 6px;
        }

        QSplitter::handle {
            background-color: %7;
            border-radius: 4px;
        }

        QSplitter::handle:hover {
            background-color: %13;
        }

        QSplitter::handle:horizontal {
            width: 8px;
            margin: 0 2px;
        }

        QSplitter::handle:vertical {
            height: 8px;
            margin: 2px 0;
        }

        QMenu {
            background-color: %2;
            color: %8;
            border: 1px solid %6;
            border-radius: 12px;
            padding: 6px;
        }

        QMenu::item {
            padding: 8px 18px;
            border-radius: 8px;
            margin: 2px;
        }

        QMenu::item:selected {
            background-color: %13;
            color: white;
        }

        QMenu::separator {
            height: 1px;
            background: %20;
            margin: 6px 8px;
        }

        QDialogButtonBox QPushButton {
            min-width: 92px;
        }

        QScrollBar:vertical {
            background: transparent;
            width: 12px;
            margin: 2px;
        }

        QScrollBar::handle:vertical {
            background: %6;
            border-radius: 5px;
            min-height: 24px;
        }

        QScrollBar::handle:vertical:hover {
            background: %13;
        }

        QScrollBar::add-line:vertical,
        QScrollBar::sub-line:vertical,
        QScrollBar::add-page:vertical,
        QScrollBar::sub-page:vertical {
            background: transparent;
            border: none;
            height: 0px;
        }

        QMenuBar,
        QStatusBar {
            background-color: %1;
            color: %9;
        }
    )")
        .arg(t.window)        // %1
        .arg(t.panel)         // %2
        .arg(t.panelRaised)   // %3
        .arg(t.field)         // %4
        .arg(t.fieldAlt)      // %5
        .arg(t.border)        // %6
        .arg(t.borderSoft)    // %7
        .arg(t.text)          // %8
        .arg(t.mutedText)     // %9
        .arg(t.titleText)     // %10
        .arg(t.hover)         // %11
        .arg(t.pressed)       // %12
        .arg(t.accent)        // %13
        .arg(t.accentHover)   // %14
        .arg(t.selection)     // %15
        .arg(t.success)       // %16
        .arg(t.successHover)  // %17
        .arg(t.clearButton)   // %18
        .arg(t.importButton)  // %19
        .arg(t.menuSeparator) // %20
        .arg(t.disabledText)  // %21
        .arg(t.disabledBg)    // %22
        .arg(t.tableGrid);    // %23
}
}

MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent),
    ui(new Ui::MainWindow)
{
    ui->setupUi(this);

    applySystemThemeStyleSheet();
#if QT_VERSION >= QT_VERSION_CHECK(6, 5, 0)
    connect(QGuiApplication::styleHints(), &QStyleHints::colorSchemeChanged,
            this, [this](Qt::ColorScheme) { applySystemThemeStyleSheet(); });
#endif

    const QString base = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QDir().mkpath(base);
    const QString dbPath = base + "/netoptimizer.db";
    if (!db_.openOrCreate(dbPath)) {
        QMessageBox::critical(this, "DB Error",
                              "Failed to open/create database:\n" + dbPath);
    }

    setupModeButtons();
    setupHtbTable();
    setupProbeUi();

    ui->splitterPanels->setChildrenCollapsible(false);
    ui->splitterPanels->setHandleWidth(8);
    ui->splitterPanels->setStretchFactor(0, 0);
    ui->splitterPanels->setStretchFactor(1, 0);
    ui->splitterPanels->setStretchFactor(2, 1);
    ui->splitterPanels->setSizes({0, 0, 560});

    ui->groupAdvancedActions->setVisible(false);
    ui->groupHtbRules->setVisible(false);
    ui->groupDetectedApps->setVisible(false);
    ui->listProfiles->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->listProfiles->setIconSize(QSize(32, 32));
    ui->listProfiles->setSpacing(2);
    ui->listProfiles->setContextMenuPolicy(Qt::CustomContextMenu);

    connect(ui->listProfiles, &QListWidget::currentItemChanged,
            this, &MainWindow::onProfileItemSelected);

    connect(ui->listProfiles, &QListWidget::customContextMenuRequested,
            this, &MainWindow::showProfileContextMenu);

    connect(ui->btnAddProfile, &QPushButton::clicked, this, [this]{
        bool ok = false;
        const QString name = QInputDialog::getText(
                                 this,
                                 "Add Profile",
                                 "Profile name:",
                                 QLineEdit::Normal,
                                 "",
                                 &ok
                                 ).trimmed();

        if (!ok)
            return;

        if (name.isEmpty()) {
            QMessageBox::warning(this, "Add Profile", "Name cannot be empty.");
            return;
        }

        const QByteArray iconPng = pickIconPngBytes();
        const int newId = db_.addProfile(name, iconPng);
        if (newId < 0) {
            QMessageBox::warning(this, "Add Profile",
                                 "Failed to add profile (maybe duplicate name).");
            return;
        }

        loadProfilesFromDb();
        logLine("Added profile: " + name);
        selectProfileById(newId);
    });

    connect(ui->btnApply, &QPushButton::clicked, this, [this]{
        if (selectedProfileId_ <= 0) {
            logLine("Select a profile first.");
            return;
        }
        if (selectedMode_.isEmpty()) {
            logLine("Select a mode first.");
            return;
        }

        db_.setLastProfileId(selectedProfileId_);
        db_.setLastMode(selectedProfileId_, selectedMode_);
        if (selectedMode_ == "htb")
            saveHtbFromUiToDb();

        const QString wan  = "default";
        const QString ifb  = "ifb0";
        const QString down = "70";
        const QString up   = "14";

        QStringList args;
        args << "--wan"  << wan
             << "--ifb"  << ifb
             << "--down" << down
             << "--up"   << up;

        if (selectedMode_ == "htb") {
            const QString ports = buildPortsStringFromTable();
            args << "--mode" << "classed"
                 << "--preset" << "balanced";
            if (!ports.isEmpty())
                args << "--ports" << ports;
            args << "--apply";
        } else if (selectedMode_ == "gaming") {
            args << "--mode" << "simple"
                 << "--preset" << "gaming"
                 << "--apply";
        } else if (selectedMode_ == "download") {
            args << "--mode" << "simple"
                 << "--preset" << "download"
                 << "--apply";
        } else {
            logLine("Unknown mode: " + selectedMode_);
            return;
        }

        runNetOpHelperPkexec(args);
    });

    connect(ui->btnClear, &QPushButton::clicked, this, [this]{
        runNetOpHelperPkexec(QStringList() << "--clear");
    });

    connect(ui->btnOpenHtbRules, &QPushButton::clicked,
            this, &MainWindow::showHtbRulesPopup);

    connect(ui->btnOpenAppImport, &QPushButton::clicked,
            this, &MainWindow::showAppPortImportPopup);

    connect(ui->btnOpenAppBlocker, &QPushButton::clicked,
            this, &MainWindow::showAppBlockerPopup);

    updateHtbRulesSummary();
    loadProfilesFromDb();
    refreshUiState();
}

MainWindow::~MainWindow()
{
    db_.close();
    delete ui;
}


void MainWindow::applySystemThemeStyleSheet()
{
    static bool applyingTheme = false;
    if (applyingTheme)
        return;

    const UiTheme theme = makeUiTheme(appPrefersDarkTheme());
    const QString css = netOptimizerStyleSheet(theme);

    // Avoid a stylesheet -> PaletteChange -> stylesheet loop.
    if (qApp->styleSheet() == css)
        return;

    applyingTheme = true;
    qApp->setStyleSheet(css);
    applyingTheme = false;
}

void MainWindow::changeEvent(QEvent *event)
{
    QMainWindow::changeEvent(event);

    // Qt may emit PaletteChange because of our own stylesheet.
    // The guard in applySystemThemeStyleSheet() prevents startup recursion,
    // while still allowing real system palette/theme changes to refresh colors.
    if (event->type() == QEvent::ApplicationPaletteChange ||
        event->type() == QEvent::PaletteChange) {
        applySystemThemeStyleSheet();
    }
}

void MainWindow::logLine(const QString &s)
{
    if (!ui || !ui->logBox)
        return;
    ui->logBox->appendPlainText(s);
}

void MainWindow::refreshUiState()
{
    const QString prof = selectedProfileName_.isEmpty() ? "(none)" : selectedProfileName_;
    const QString mode = selectedMode_.isEmpty() ? "(none)" : selectedMode_;

    ui->selectedProfileLabel->setText(selectedProfileName_.isEmpty()
                                          ? "No profile selected"
                                          : selectedProfileName_);
    ui->selectedSummaryLabel->setText(
        QString("Profile: %1   Mode: %2").arg(prof, mode)
        );

    const bool hasValidProfile = (selectedProfileId_ > 0);
    const bool readyToApply = hasValidProfile && !selectedMode_.isEmpty();
    const bool showAdvancedTools = hasValidProfile && selectedMode_ == "htb";

    ui->btnApply->setEnabled(readyToApply);
    ui->groupAdvancedActions->setVisible(showAdvancedTools);

    // The heavy HTB rule editor and app importer now live in popups.
    // These old widgets are kept hidden as the internal state holder.
    ui->groupHtbRules->setVisible(false);
    ui->groupDetectedApps->setVisible(false);
    ui->splitterPanels->setSizes({0, 0, 560});

    ui->btnOpenHtbRules->setEnabled(showAdvancedTools);
    ui->btnOpenAppImport->setEnabled(showAdvancedTools);
    ui->groupAppBlockActions->setVisible(hasValidProfile);
    ui->btnOpenAppBlocker->setEnabled(hasValidProfile);
    ui->lblAppBlockSummary->setText(hasValidProfile
                                        ? "Use App Blocker to block, unblock, or inspect app internet access."
                                        : "Select a profile to manage app blocks.");
    ui->btnProbeImportSelected->setEnabled(showAdvancedTools && ui->listDetectedApps->currentItem() != nullptr);
    updateHtbRulesSummary();
}

void MainWindow::setupModeButtons()
{
    QButtonGroup *modeGroup = new QButtonGroup(this);
    modeGroup->setExclusive(true);

    modeGroup->addButton(ui->btnModeGaming);
    modeGroup->addButton(ui->btnModeDownload);
    modeGroup->addButton(ui->btnModeHtb);

    ui->btnModeGaming->setProperty("modeKey", "gaming");
    ui->btnModeDownload->setProperty("modeKey", "download");
    ui->btnModeHtb->setProperty("modeKey", "htb");

    connect(modeGroup, &QButtonGroup::buttonClicked,
            this, &MainWindow::onModeSelected);
}

void MainWindow::setupHtbTable()
{
    auto *t = ui->tblHtbRules;
    t->setSelectionBehavior(QAbstractItemView::SelectRows);
    t->setSelectionMode(QAbstractItemView::SingleSelection);
    t->setAlternatingRowColors(true);
    t->verticalHeader()->setVisible(false);
    t->verticalHeader()->setDefaultSectionSize(36);
    t->setMinimumHeight(250);
    t->horizontalHeader()->setStretchLastSection(true);
    t->horizontalHeader()->setDefaultAlignment(Qt::AlignCenter);

    auto *hh = t->horizontalHeader();
    hh->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    hh->setSectionResizeMode(1, QHeaderView::Stretch);
    hh->setSectionResizeMode(2, QHeaderView::ResizeToContents);

    connect(ui->btnHtbAddRow, &QPushButton::clicked, this, &MainWindow::htbAddRow);
    connect(ui->btnHtbRemoveRow, &QPushButton::clicked, this, &MainWindow::htbRemoveSelectedRow);
    connect(ui->btnHtbClearRows, &QPushButton::clicked, this, &MainWindow::htbClearRows);
}

void MainWindow::setupProbeUi()
{
    ui->listDetectedApps->setSelectionMode(QAbstractItemView::SingleSelection);
    ui->listDetectedApps->setUniformItemSizes(true);
    ui->listDetectedApps->setWrapping(false);
    ui->cmbDetectedPriority->setMinimumContentsLength(7);
    ui->cmbDetectedPriority->setMinimumWidth(96);
    ui->cmbDetectedPriority->setCurrentText("high");
    ui->btnProbeImportSelected->setEnabled(false);

    connect(ui->btnProbeRefresh, &QPushButton::clicked,
            this, &MainWindow::refreshProbeData);

    connect(ui->btnProbeImportSelected, &QPushButton::clicked,
            this, &MainWindow::importSelectedDetectedApp);

    connect(ui->listDetectedApps, &QListWidget::currentItemChanged,
            this,
            [this](QListWidgetItem *, QListWidgetItem *) {
                updateDetectedAppStatus();
                refreshUiState();
            });

    connect(ui->listDetectedApps, &QListWidget::itemDoubleClicked,
            this,
            [this](QListWidgetItem *) { importSelectedDetectedApp(); });
}

void MainWindow::loadProfilesFromDb()
{
    ui->listProfiles->blockSignals(true);
    ui->listProfiles->clear();

    const auto profiles = db_.getProfiles();
    const int lastId = db_.getLastProfileId();
    int selectRow = -1;

    for (int i = 0; i < profiles.size(); ++i) {
        const auto &p = profiles.at(i);
        auto *item = new QListWidgetItem(p.name);
        item->setData(Qt::UserRole, p.id);

        if (!p.iconPng.isEmpty()) {
            QPixmap px;
            px.loadFromData(p.iconPng, "PNG");
            if (!px.isNull())
                item->setIcon(QIcon(px));
        }

        item->setSizeHint(QSize(item->sizeHint().width(), 52));
        ui->listProfiles->addItem(item);

        if (p.id == lastId)
            selectRow = i;
    }

    ui->listProfiles->blockSignals(false);

    if (ui->listProfiles->count() > 0) {
        if (selectRow >= 0)
            ui->listProfiles->setCurrentRow(selectRow);
        else
            ui->listProfiles->setCurrentRow(0);
    } else {
        selectedProfileId_ = -1;
        selectedProfileName_.clear();
        selectedMode_.clear();
        ui->groupHtbRules->setVisible(false);
        ui->groupDetectedApps->setVisible(false);
    }

    refreshUiState();
}

void MainWindow::selectProfileById(int profileId)
{
    for (int i = 0; i < ui->listProfiles->count(); ++i) {
        auto *item = ui->listProfiles->item(i);
        if (item && item->data(Qt::UserRole).toInt() == profileId) {
            ui->listProfiles->setCurrentItem(item);
            return;
        }
    }
}

void MainWindow::onProfileItemSelected(QListWidgetItem *current, QListWidgetItem *previous)
{
    Q_UNUSED(previous);

    if (!current)
        return;

    if (selectedProfileId_ > 0 && selectedMode_ == "htb")
        saveHtbFromUiToDb();

    selectedProfileId_ = current->data(Qt::UserRole).toInt();
    selectedProfileName_ = current->text();

    db_.setLastProfileId(selectedProfileId_);

    loadModeForCurrentProfile();
    loadHtbFromDbToUi();

    if (selectedMode_ == "htb") {
        ui->lblProbeStatus->setText("Open App Port Import to refresh detected app ports.");
    } else {
        probeApps_.clear();
        probeSockets_.clear();
        ui->listDetectedApps->clear();
        ui->lblProbeStatus->setText("Switch to HTB Advanced to import detected app ports.");
    }

    logLine(QString("Selected profile: %1 (id=%2)")
                .arg(selectedProfileName_)
                .arg(selectedProfileId_));

    refreshUiState();
}

void MainWindow::showProfileContextMenu(const QPoint &pos)
{
    QListWidgetItem *item = ui->listProfiles->itemAt(pos);
    if (!item)
        return;

    ui->listProfiles->setCurrentItem(item);

    const int profileId = item->data(Qt::UserRole).toInt();
    const QString profileName = item->text();
    const bool isGlobal = (profileName == "Global");
    const bool hasIcon = !db_.getProfileIconData(profileId).isEmpty();

    QMenu menu(this);

    QAction *changeIconAction = menu.addAction("Set Icon...");
    QAction *clearIconAction = menu.addAction("Clear Icon");
    QAction *deleteAction = menu.addAction("Delete Profile");

    clearIconAction->setEnabled(hasIcon);
    deleteAction->setEnabled(!isGlobal && profileId > 0);

    QAction *chosen = menu.exec(ui->listProfiles->viewport()->mapToGlobal(pos));
    if (!chosen)
        return;

    if (chosen == changeIconAction) {
        setCurrentProfileIconFromDialog();
    } else if (chosen == clearIconAction) {
        clearCurrentProfileIcon();
    } else if (chosen == deleteAction) {
        deleteCurrentProfile();
    }
}

void MainWindow::loadModeForCurrentProfile()
{
    if (selectedProfileId_ <= 0) {
        selectedMode_.clear();
        ui->btnModeGaming->setChecked(false);
        ui->btnModeDownload->setChecked(false);
        ui->btnModeHtb->setChecked(false);
        ui->groupHtbRules->setVisible(false);
        ui->groupDetectedApps->setVisible(false);
        return;
    }

    selectedMode_ = db_.getLastMode(selectedProfileId_);

    for (auto *b : {ui->btnModeGaming, ui->btnModeDownload, ui->btnModeHtb})
        b->setChecked(false);

    if (selectedMode_ == "gaming")
        ui->btnModeGaming->setChecked(true);
    else if (selectedMode_ == "download")
        ui->btnModeDownload->setChecked(true);
    else if (selectedMode_ == "htb")
        ui->btnModeHtb->setChecked(true);

    ui->groupHtbRules->setVisible(false);
    ui->groupDetectedApps->setVisible(false);
}

void MainWindow::setModeForCurrentProfile(const QString &modeKey)
{
    if (selectedProfileId_ <= 0)
        return;

    if (modeKey != "gaming" && modeKey != "download" && modeKey != "htb")
        return;

    selectedMode_ = modeKey;
    db_.setLastMode(selectedProfileId_, selectedMode_);

    ui->groupHtbRules->setVisible(false);
    ui->groupDetectedApps->setVisible(false);

    if (selectedMode_ == "htb") {
        loadHtbFromDbToUi();
        ui->lblProbeStatus->setText("Open App Port Import to refresh detected app ports.");
    } else {
        probeApps_.clear();
        probeSockets_.clear();
        ui->listDetectedApps->clear();
        ui->lblProbeStatus->setText("Switch to HTB Advanced to import detected app ports.");
    }

    logLine("Selected mode: " + selectedMode_);
    refreshUiState();
}

void MainWindow::onModeSelected(QAbstractButton *btn)
{
    if (!btn)
        return;

    if (selectedMode_ == "htb")
        saveHtbFromUiToDb();

    setModeForCurrentProfile(btn->property("modeKey").toString());
}

bool MainWindow::canDeleteCurrentProfile() const
{
    if (selectedProfileName_ == "Global")
        return false;
    return selectedProfileId_ > 0;
}

void MainWindow::deleteCurrentProfile()
{
    if (selectedProfileId_ <= 0) {
        logLine("No profile selected.");
        return;
    }

    if (selectedProfileName_ == "Global") {
        logLine("Global cannot be deleted.");
        return;
    }

    const QString name = selectedProfileName_;
    const int id = selectedProfileId_;

    if (QMessageBox::question(this, "Delete Profile",
                              QString("Delete profile '%1'?").arg(name))
        != QMessageBox::Yes) {
        return;
    }

    if (!db_.deleteProfile(id)) {
        QMessageBox::warning(this, "Delete Profile",
                             "Failed to delete profile from DB.");
        return;
    }

    selectedProfileId_ = -1;
    selectedProfileName_.clear();
    selectedMode_.clear();

    loadProfilesFromDb();
    logLine("Deleted profile: " + name);
    refreshUiState();
}

QByteArray MainWindow::pickIconPngBytes()
{
    const QString path = QFileDialog::getOpenFileName(
        this,
        "Choose Profile Icon",
        QString(),
        "Images (*.png *.jpg *.jpeg *.bmp *.webp *.xpm)"
        );

    if (path.isEmpty())
        return {};

    QPixmap px(path);
    if (px.isNull()) {
        QMessageBox::warning(this, "Profile Icon", "Failed to load the selected image.");
        return {};
    }

    const QPixmap scaled = px.scaled(128, 128, Qt::KeepAspectRatio, Qt::SmoothTransformation);

    QByteArray bytes;
    QBuffer buffer(&bytes);
    if (!buffer.open(QIODevice::WriteOnly))
        return {};

    if (!scaled.save(&buffer, "PNG")) {
        QMessageBox::warning(this, "Profile Icon", "Failed to convert image to PNG.");
        return {};
    }

    return bytes;
}

bool MainWindow::setCurrentProfileIconFromDialog()
{
    if (selectedProfileId_ <= 0) {
        logLine("No profile selected.");
        return false;
    }

    const QByteArray iconPng = pickIconPngBytes();
    if (iconPng.isEmpty())
        return false;

    if (!db_.setProfileIconData(selectedProfileId_, iconPng)) {
        QMessageBox::warning(this, "Profile Icon", "Failed to save icon.");
        return false;
    }

    reloadCurrentProfileVisual();
    logLine("Updated icon for profile: " + selectedProfileName_);
    return true;
}

void MainWindow::clearCurrentProfileIcon()
{
    if (selectedProfileId_ <= 0) {
        logLine("No profile selected.");
        return;
    }

    if (!db_.clearProfileIcon(selectedProfileId_)) {
        QMessageBox::warning(this, "Profile Icon", "Failed to remove icon.");
        return;
    }

    reloadCurrentProfileVisual();
    logLine("Removed icon from profile: " + selectedProfileName_);
}

void MainWindow::reloadCurrentProfileVisual()
{
    if (selectedProfileId_ <= 0)
        return;

    const QByteArray iconPng = db_.getProfileIconData(selectedProfileId_);

    for (int i = 0; i < ui->listProfiles->count(); ++i) {
        auto *item = ui->listProfiles->item(i);
        if (!item)
            continue;

        if (item->data(Qt::UserRole).toInt() == selectedProfileId_) {
            item->setText(selectedProfileName_);
            if (!iconPng.isEmpty()) {
                QPixmap px;
                px.loadFromData(iconPng, "PNG");
                if (!px.isNull())
                    item->setIcon(QIcon(px));
                else
                    item->setIcon(QIcon());
            } else {
                item->setIcon(QIcon());
            }
            break;
        }
    }
}

QVector<HtbRule> MainWindow::readHtbRulesFromUi() const
{
    QVector<HtbRule> rules;
    auto *t = ui->tblHtbRules;

    for (int r = 0; r < t->rowCount(); ++r) {
        auto *protoCb = qobject_cast<QComboBox*>(t->cellWidget(r, 0));
        auto *prioCb  = qobject_cast<QComboBox*>(t->cellWidget(r, 2));
        auto *portIt  = t->item(r, 1);

        if (!protoCb || !prioCb || !portIt)
            continue;

        bool ok = false;
        const int port = portIt->text().trimmed().toInt(&ok);
        if (!ok || port < 1 || port > 65535)
            continue;

        HtbRule rule;
        rule.proto = protoCb->currentText().trimmed();
        rule.port  = port;
        rule.prio  = prioCb->currentText().trimmed();
        rules.push_back(rule);
    }

    return rules;
}

void MainWindow::writeHtbRulesToUi(const QVector<HtbRule> &rules)
{
    auto *t = ui->tblHtbRules;
    t->setRowCount(0);

    for (const auto &r : rules) {
        const int row = t->rowCount();
        t->insertRow(row);

        auto *proto = new QComboBox(t);
        proto->addItems({"udp", "tcp"});
        proto->setCurrentText(r.proto);
        t->setCellWidget(row, 0, proto);

        auto *portItem = new QTableWidgetItem(QString::number(r.port));
        portItem->setTextAlignment(Qt::AlignCenter);
        t->setItem(row, 1, portItem);

        auto *prio = new QComboBox(t);
        prio->addItems({"high", "normal", "bulk"});
        prio->setCurrentText(r.prio);
        t->setCellWidget(row, 2, prio);
    }

    updateHtbRulesSummary();
}

void MainWindow::saveHtbFromUiToDb()
{
    if (selectedProfileId_ <= 0)
        return;

    const auto rules = readHtbRulesFromUi();
    QList<HtbRule> list;
    for (const auto &r : rules)
        list.push_back(r);

    db_.replaceHtbRules(selectedProfileId_, list);
}

void MainWindow::loadHtbFromDbToUi()
{
    if (selectedProfileId_ <= 0)
        return;

    const auto list = db_.getHtbRules(selectedProfileId_);
    QVector<HtbRule> vec;
    vec.reserve(list.size());
    for (const auto &r : list)
        vec.push_back(r);

    writeHtbRulesToUi(vec);
}

void MainWindow::htbAddRow()
{
    auto *t = ui->tblHtbRules;
    const int row = t->rowCount();
    t->insertRow(row);

    auto *proto = new QComboBox(t);
    proto->addItems({"udp", "tcp"});
    t->setCellWidget(row, 0, proto);

    auto *portItem = new QTableWidgetItem("27015");
    portItem->setTextAlignment(Qt::AlignCenter);
    t->setItem(row, 1, portItem);

    auto *prio = new QComboBox(t);
    prio->addItems({"high", "normal", "bulk"});
    t->setCellWidget(row, 2, prio);

    t->setCurrentCell(row, 1);

    if (selectedMode_ == "htb")
        saveHtbFromUiToDb();

    updateHtbRulesSummary();
}

void MainWindow::htbRemoveSelectedRow()
{
    auto *t = ui->tblHtbRules;
    const int row = t->currentRow();
    if (row >= 0)
        t->removeRow(row);

    if (selectedMode_ == "htb")
        saveHtbFromUiToDb();

    updateHtbRulesSummary();
}

void MainWindow::htbClearRows()
{
    ui->tblHtbRules->setRowCount(0);

    if (selectedMode_ == "htb")
        saveHtbFromUiToDb();

    updateHtbRulesSummary();
}

QString MainWindow::buildPortsStringFromTable() const
{
    QStringList parts;
    const auto rules = readHtbRulesFromUi();

    for (const auto &r : rules)
        parts << QString("%1:%2=%3").arg(r.proto).arg(r.port).arg(r.prio);

    return parts.join(',');
}

void MainWindow::runNetOpHelperPkexec(const QStringList &args)
{
    auto *p = new QProcess(this);

    QStringList pkArgs;
    pkArgs << NETOPHELPER_PATH;
    pkArgs << args;

    logLine("Running: pkexec " + pkArgs.join(' '));

    connect(p, &QProcess::readyReadStandardOutput, this, [this, p]{
        const QString out = QString::fromUtf8(p->readAllStandardOutput()).trimmed();
        if (!out.isEmpty())
            logLine(out);
    });

    connect(p, &QProcess::readyReadStandardError, this, [this, p]{
        const QString err = QString::fromUtf8(p->readAllStandardError()).trimmed();
        if (!err.isEmpty())
            logLine(err);
    });

    connect(p,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this,
            [this, p](int code, QProcess::ExitStatus st){
                logLine(QString("Finished: exitCode=%1 (%2)")
                            .arg(code)
                            .arg(st == QProcess::NormalExit ? "NormalExit" : "CrashExit"));
                p->deleteLater();
            });

    p->start("pkexec", pkArgs);
    if (!p->waitForStarted(2000)) {
        logLine("ERROR: failed to start pkexec.");
        p->deleteLater();
    }
}

QString MainWindow::resolveProbePortServicePath() const
{
    const QStringList candidates = {
        QDir(QCoreApplication::applicationDirPath()).filePath("probePortService"),
        QString::fromUtf8(PROBEPORTSERVICE_PATH)
    };

    for (const QString &candidate : candidates) {
        const QFileInfo fi(candidate);
        if (fi.exists() && fi.isFile() && fi.isExecutable())
            return fi.absoluteFilePath();
    }

    return QString::fromUtf8(PROBEPORTSERVICE_PATH);
}

bool MainWindow::runProbeProcess(const QStringList &args,
                                 QByteArray &stdoutData,
                                 QByteArray &stderrData) const
{
    const QString probePath = resolveProbePortServicePath();
    const QFileInfo fi(probePath);
    if (!fi.exists() || !fi.isFile() || !fi.isExecutable()) {
        stderrData = "probePortService not found or not executable: " + probePath.toUtf8();
        stdoutData.clear();
        return false;
    }

    QProcess p;
    p.start(probePath, args);

    if (!p.waitForStarted(2000)) {
        stderrData = "Failed to start probePortService.";
        stdoutData.clear();
        return false;
    }

    if (!p.waitForFinished(5000)) {
        p.kill();
        p.waitForFinished(1000);
        stderrData = "probePortService timed out.";
        stdoutData = p.readAllStandardOutput();
        return false;
    }

    stdoutData = p.readAllStandardOutput();
    stderrData = p.readAllStandardError();

    if (p.exitStatus() != QProcess::NormalExit || p.exitCode() != 0)
        return false;

    return true;
}

void MainWindow::refreshProbeData()
{
    probeApps_.clear();
    probeSockets_.clear();
    ui->listDetectedApps->clear();

    QByteArray summaryOut;
    QByteArray summaryErr;
    if (!runProbeProcess({"--mode", "summary", "--scope", "user", "--include-services", "--format", "json"},
                         summaryOut, summaryErr)) {
        ui->lblProbeStatus->setText("Failed to read running apps from probePortService.");
        logLine(QString("probePortService summary failed: %1")
                    .arg(QString::fromUtf8(summaryErr).trimmed()));
        refreshUiState();
        return;
    }

    QByteArray advancedOut;
    QByteArray advancedErr;
    if (!runProbeProcess({"--mode", "advanced", "--scope", "user", "--format", "json"},
                         advancedOut, advancedErr)) {
        ui->lblProbeStatus->setText("Summary loaded, but advanced socket details failed.");
        logLine(QString("probePortService advanced failed: %1")
                    .arg(QString::fromUtf8(advancedErr).trimmed()));
    }

    {
        const QJsonDocument doc = QJsonDocument::fromJson(summaryOut);
        const QJsonObject root = doc.object();
        const QJsonArray groups = root.value("groups").toArray();

        for (const QJsonValue &value : groups) {
            const QJsonObject obj = value.toObject();

            ProbeAppEntry app;
            app.friendlyName = obj.value("friendly_name").toString().trimmed();
            app.kind = obj.value("kind").toString().trimmed();

            const QJsonArray protoArr = obj.value("protocols").toArray();
            for (const QJsonValue &protoVal : protoArr)
                app.protocols << protoVal.toString().trimmed();

            const QJsonArray portArr = obj.value("interesting_ports").toArray();
            for (const QJsonValue &portVal : portArr)
                app.interestingPorts.push_back(portVal.toInt());

            const QJsonArray pidArr = obj.value("pid_samples").toArray();
            for (const QJsonValue &pidVal : pidArr)
                appendUniquePid(&app.pids, static_cast<qint64>(pidVal.toDouble()));

            if (!app.friendlyName.isEmpty())
                probeApps_.insert(app.friendlyName, app);
        }
    }

    {
        const QJsonDocument doc = QJsonDocument::fromJson(advancedOut);
        const QJsonObject root = doc.object();
        const QJsonArray sockets = root.value("sockets").toArray();

        for (const QJsonValue &value : sockets) {
            const QJsonObject obj = value.toObject();

            ProbeSocketEntry socket;
            socket.friendlyName = obj.value("friendly_name").toString().trimmed();
            socket.pid = static_cast<qint64>(obj.value("pid").toDouble());
            socket.proto = obj.value("proto").toString().trimmed().toLower();
            socket.state = obj.value("state").toString().trimmed();
            socket.localAddress = obj.value("local_address").toString().trimmed();
            socket.localPort = obj.value("local_port").toInt();
            socket.remoteAddress = obj.value("remote_address").toString().trimmed();
            socket.remotePort = obj.value("remote_port").toInt();

            if (!socket.friendlyName.isEmpty())
                probeSockets_.push_back(socket);
        }
    }


    // Augment summary groups with advanced socket data so apps that summary misses
    // (for example if they were classified oddly) still appear in the UI.
    for (const ProbeSocketEntry &socket : probeSockets_) {
        if (socket.friendlyName.isEmpty())
            continue;

        ProbeAppEntry &app = probeApps_[socket.friendlyName];
        if (app.friendlyName.isEmpty()) {
            app.friendlyName = socket.friendlyName;
            app.kind = "app";
        }

        appendUniquePid(&app.pids, socket.pid);

        if (!socket.proto.isEmpty() && !app.protocols.contains(socket.proto))
            app.protocols.push_back(socket.proto);

        int chosenPort = 0;
        bool fromLocalPort = false;

        if (socket.state == "LISTEN") {
            chosenPort = socket.localPort;
            fromLocalPort = true;
        } else if (socket.remotePort > 0) {
            chosenPort = socket.remotePort;
        } else if (socket.localPort > 0 && socket.localPort <= 49151) {
            chosenPort = socket.localPort;
            fromLocalPort = true;
        }

        if (shouldIgnoreDetectedPort(socket, chosenPort, fromLocalPort))
            continue;

        if (!app.interestingPorts.contains(chosenPort))
            app.interestingPorts.push_back(chosenPort);
    }

    for (auto it = probeApps_.begin(); it != probeApps_.end(); ++it) {
        auto &ports = it.value().interestingPorts;
        std::sort(ports.begin(), ports.end());
        ports.erase(std::unique(ports.begin(), ports.end()), ports.end());

        QStringList &protocols = it.value().protocols;
        protocols.removeDuplicates();
        std::sort(protocols.begin(), protocols.end());
    }

    populateDetectedAppsList();

    if (probeApps_.isEmpty()) {
        ui->lblProbeStatus->setText("No running apps with useful ports were detected.");
        logLine("probePortService returned no app groups.");
    } else {
        logLine(QString("probePortService detected %1 app(s).").arg(probeApps_.size()));
        updateDetectedAppStatus();
    }

    refreshUiState();
}

void MainWindow::populateDetectedAppsList()
{
    const QString previousSelection = ui->listDetectedApps->currentItem()
    ? ui->listDetectedApps->currentItem()->data(Qt::UserRole).toString()
    : QString();

    ui->listDetectedApps->clear();

    QList<ProbeAppEntry> apps = probeApps_.values();
    std::sort(apps.begin(), apps.end(), [](const ProbeAppEntry &a, const ProbeAppEntry &b) {
        return a.friendlyName.toLower() < b.friendlyName.toLower();
    });

    int restoreRow = -1;

    for (int i = 0; i < apps.size(); ++i) {
        const ProbeAppEntry &app = apps.at(i);

        QStringList portTexts;
        for (int port : app.interestingPorts)
            portTexts << QString::number(port);

        const QString protocols = app.protocols.join('/');
        QString subtitle;
        if (portTexts.isEmpty()) {
            subtitle = "no suggested ports";
        } else {
            const int shown = std::min<int>(4, static_cast<int>(portTexts.size()));
            subtitle = portTexts.mid(0, shown).join(", ");
            if (portTexts.size() > shown)
                subtitle += QString("  +%1").arg(portTexts.size() - shown);
        }

        auto *item = new QListWidgetItem(
            QString("%1   ·   %2").arg(app.friendlyName, subtitle)
            );
        item->setData(Qt::UserRole, app.friendlyName);
        const QString pidText = pidsToCsv(app.pids);
        item->setToolTip(QString("%1\nKind: %2\nProtocols: %3\nPorts: %4\nPIDs: %5")
                             .arg(app.friendlyName,
                                  app.kind,
                                  protocols,
                                  subtitle,
                                  pidText.isEmpty() ? QString("(none)") : pidText));
        ui->listDetectedApps->addItem(item);

        if (!previousSelection.isEmpty() && previousSelection == app.friendlyName)
            restoreRow = i;
    }

    if (ui->listDetectedApps->count() > 0) {
        ui->listDetectedApps->setCurrentRow(restoreRow >= 0 ? restoreRow : 0);
    } else {
        ui->btnProbeImportSelected->setEnabled(false);
    }
}

QVector<HtbRule> MainWindow::buildDetectedRulesForApp(const QString &friendlyName,
                                                      const QString &priority) const
{
    QVector<HtbRule> rules;
    QSet<QString> seen;

    auto appendRule = [&](const QString &proto, int port) {
        if (proto.isEmpty() || port <= 0)
            return;

        const QString key = proto + ":" + QString::number(port);
        if (seen.contains(key))
            return;

        HtbRule rule;
        rule.proto = proto;
        rule.port = port;
        rule.prio = priority;
        rules.push_back(rule);
        seen.insert(key);
    };

    for (const ProbeSocketEntry &socket : probeSockets_) {
        if (socket.friendlyName != friendlyName)
            continue;

        int chosenPort = 0;
        bool fromLocalPort = false;

        if (socket.state == "LISTEN") {
            chosenPort = socket.localPort;
            fromLocalPort = true;
        } else if (socket.remotePort > 0) {
            chosenPort = socket.remotePort;
        } else if (socket.localPort > 0 && socket.localPort <= 49151) {
            chosenPort = socket.localPort;
            fromLocalPort = true;
        }

        if (shouldIgnoreDetectedPort(socket, chosenPort, fromLocalPort))
            continue;

        appendRule(socket.proto, chosenPort);
    }

    if (rules.isEmpty()) {
        const auto appIt = probeApps_.constFind(friendlyName);
        if (appIt != probeApps_.constEnd()) {
            const ProbeAppEntry &app = appIt.value();
            for (const QString &proto : app.protocols) {
                for (int port : app.interestingPorts)
                    appendRule(proto, port);
            }
        }
    }

    std::sort(rules.begin(), rules.end(), [](const HtbRule &a, const HtbRule &b) {
        if (a.proto != b.proto)
            return a.proto < b.proto;
        return a.port < b.port;
    });

    return rules;
}

bool MainWindow::shouldIgnoreDetectedPort(const ProbeSocketEntry &socket,
                                          int chosenPort,
                                          bool fromLocalPort) const
{
    if (chosenPort <= 0 || chosenPort > 65535)
        return true;

    if (chosenPort == 5353 || chosenPort == 1900 || chosenPort == 137
        || chosenPort == 138 || chosenPort == 139)
        return true;

    const auto isMulticastAddress = [](const QString &addr) {
        return addr.startsWith("224.")
        || addr.startsWith("239.")
            || addr.startsWith("ff", Qt::CaseInsensitive);
    };

    if (isMulticastAddress(socket.localAddress) || isMulticastAddress(socket.remoteAddress))
        return true;

    if (fromLocalPort && socket.state != "LISTEN" && chosenPort > 49151)
        return true;

    return false;
}

void MainWindow::importSelectedDetectedApp()
{
    if (selectedMode_ != "htb") {
        logLine("Switch to HTB Advanced before importing detected ports.");
        return;
    }

    QListWidgetItem *item = ui->listDetectedApps->currentItem();
    if (!item) {
        logLine("Select a detected app first.");
        return;
    }

    const QString friendlyName = item->data(Qt::UserRole).toString();
    const QString action = ui->cmbDetectedPriority->currentText().trimmed().toLower();
    appendDetectedRulesForApp(friendlyName, action);
}

void MainWindow::updateDetectedAppStatus()
{
    QListWidgetItem *item = ui->listDetectedApps->currentItem();
    if (!item) {
        if (probeApps_.isEmpty())
            ui->lblProbeStatus->setText("No probe data loaded.");
        else
            ui->lblProbeStatus->setText(QString("Detected %1 running app(s).").arg(probeApps_.size()));
        return;
    }

    const QString friendlyName = item->data(Qt::UserRole).toString();
    const auto it = probeApps_.constFind(friendlyName);
    if (it == probeApps_.constEnd()) {
        ui->lblProbeStatus->setText(QString("Selected: %1").arg(friendlyName));
        return;
    }

    QStringList portTexts;
    for (int port : it.value().interestingPorts)
        portTexts << QString::number(port);

    const QString pidText = pidsToCsv(it.value().pids);
    ui->lblProbeStatus->setText(
        QString("Selected: %1   Suggested ports: %2   PIDs: %3")
            .arg(friendlyName,
                 portTexts.isEmpty() ? QString("(none)") : portTexts.join(", "),
                 pidText.isEmpty() ? QString("(none)") : pidText)
        );
}
bool MainWindow::blockDetectedApp(const QString &friendlyName)
{
    const auto it = probeApps_.constFind(friendlyName);
    if (it == probeApps_.constEnd()) {
        logLine("No probe data found for: " + friendlyName);
        return false;
    }

    const QString pidCsv = pidsToCsv(it.value().pids);
    if (pidCsv.isEmpty()) {
        logLine("Cannot block app because no PID was detected for: " + friendlyName);
        QMessageBox::warning(this,
                             "Block App",
                             "No PID was detected for this app. Refresh the app list while the app is running, then try again.");
        return false;
    }

    runNetOpHelperPkexec(QStringList()
                         << "--app-block-add"
                         << "--app-name" << friendlyName
                         << "--pids" << pidCsv
                         << "--app-block-mode" << "block");

    logLine(QString("Requested internet block for %1 (PID(s): %2).")
                .arg(friendlyName, pidCsv));
    return true;
}

bool MainWindow::unblockDetectedApp(const QString &friendlyName)
{
    const QString appName = friendlyName.trimmed();
    if (appName.isEmpty()) {
        QMessageBox::warning(this, "Unblock App", "Choose an app or type an app name first.");
        return false;
    }

    runNetOpHelperPkexec(QStringList()
                         << "--app-block-remove"
                         << "--app-name" << appName);

    logLine("Requested internet unblock for " + appName + ".");
    return true;
}

void MainWindow::updateHtbRulesSummary()
{
    if (!ui || !ui->lblHtbRulesSummary)
        return;

    const QVector<HtbRule> rules = readHtbRulesFromUi();
    if (rules.isEmpty()) {
        ui->lblHtbRulesSummary->setText("No HTB class rules saved for this profile.");
        return;
    }

    int high = 0;
    int normal = 0;
    int bulk = 0;
    for (const HtbRule &rule : rules) {
        if (rule.prio == "high")
            ++high;
        else if (rule.prio == "normal")
            ++normal;
        else if (rule.prio == "bulk")
            ++bulk;
    }

    ui->lblHtbRulesSummary->setText(
        QString("%1 HTB rule(s): %2 high, %3 normal, %4 bulk")
            .arg(rules.size())
            .arg(high)
            .arg(normal)
            .arg(bulk));
}

int MainWindow::appendDetectedRulesForApp(const QString &friendlyName,
                                          const QString &priority)
{
    const QVector<HtbRule> imported = buildDetectedRulesForApp(friendlyName, priority);
    if (imported.isEmpty()) {
        logLine("No useful ports were found for: " + friendlyName);
        return -1;
    }

    QVector<HtbRule> current = readHtbRulesFromUi();
    QSet<QString> existing;
    for (const HtbRule &rule : current)
        existing.insert(rule.proto + ":" + QString::number(rule.port));

    int added = 0;
    for (const HtbRule &rule : imported) {
        const QString key = rule.proto + ":" + QString::number(rule.port);
        if (existing.contains(key))
            continue;

        current.push_back(rule);
        existing.insert(key);
        ++added;
    }

    writeHtbRulesToUi(current);

    if (selectedMode_ == "htb")
        saveHtbFromUiToDb();

    logLine(QString("Imported %1 new HTB rule(s) from %2.")
                .arg(added)
                .arg(friendlyName));

    if (added == 0)
        logLine("All detected ports for that app were already in the table.");

    updateHtbRulesSummary();
    refreshUiState();
    return added;
}

void MainWindow::showHtbRulesPopup()
{
    if (selectedProfileId_ <= 0 || selectedMode_ != "htb") {
        logLine("Select a profile and switch to HTB Advanced first.");
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle("HTB Class Rules");
    dialog.resize(680, 460);

    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);

    auto *hint = new QLabel(
        "Add per-port class rules here instead of crowding the main page. "
        "Use high for latency-sensitive traffic, normal for default traffic, and bulk for background traffic.",
        &dialog);
    hint->setWordWrap(true);
    layout->addWidget(hint);

    auto *table = new QTableWidget(&dialog);
    configureHtbEditorTable(table);
    writeRulesToEditorTable(table, readHtbRulesFromUi());
    layout->addWidget(table, 1);

    auto *rowButtons = new QHBoxLayout();
    auto *btnAdd = new QPushButton("Add Rule...", &dialog);
    auto *btnRemove = new QPushButton("Remove Selected", &dialog);
    auto *btnClear = new QPushButton("Clear All", &dialog);
    rowButtons->addWidget(btnAdd);
    rowButtons->addWidget(btnRemove);
    rowButtons->addWidget(btnClear);
    rowButtons->addStretch();
    layout->addLayout(rowButtons);

    auto openAddRuleDialog = [&]() {
        QDialog addDialog(&dialog);
        addDialog.setWindowTitle("Add HTB Class Rule");
        auto *formLayout = new QVBoxLayout(&addDialog);
        formLayout->setContentsMargins(16, 16, 16, 16);
        formLayout->setSpacing(12);

        auto *form = new QFormLayout();
        auto *proto = makeProtoCombo(&addDialog, "udp");
        auto *port = new QSpinBox(&addDialog);
        port->setRange(1, 65535);
        port->setValue(27015);
        auto *priority = makePriorityCombo(&addDialog, "high");

        form->addRow("Protocol", proto);
        form->addRow("Port", port);
        form->addRow("Class", priority);
        formLayout->addLayout(form);

        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
                                             Qt::Horizontal,
                                             &addDialog);
        formLayout->addWidget(buttons);
        connect(buttons, &QDialogButtonBox::accepted, &addDialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &addDialog, &QDialog::reject);

        if (addDialog.exec() != QDialog::Accepted)
            return;

        HtbRule rule;
        rule.proto = proto->currentText().trimmed().toLower();
        rule.port = port->value();
        rule.prio = priority->currentText().trimmed().toLower();
        addHtbEditorRow(table, rule);
    };

    connect(btnAdd, &QPushButton::clicked, &dialog, openAddRuleDialog);
    connect(btnRemove, &QPushButton::clicked, &dialog, [table] {
        const int row = table->currentRow();
        if (row >= 0)
            table->removeRow(row);
    });
    connect(btnClear, &QPushButton::clicked, &dialog, [table] {
        table->setRowCount(0);
    });

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
                                         Qt::Horizontal,
                                         &dialog);
    buttons->button(QDialogButtonBox::Ok)->setText("Save Rules");
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (dialog.exec() != QDialog::Accepted)
        return;

    const QVector<HtbRule> rules = rulesFromEditorTable(table);
    writeHtbRulesToUi(rules);
    saveHtbFromUiToDb();
    updateHtbRulesSummary();
    logLine(QString("Saved %1 HTB class rule(s).").arg(rules.size()));
}

void MainWindow::showAppPortImportPopup()
{
    if (selectedProfileId_ <= 0 || selectedMode_ != "htb") {
        logLine("Select a profile and switch to HTB Advanced first.");
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle("Import App Ports");
    dialog.resize(740, 500);

    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);

    auto *status = new QLabel("Refresh to detect running apps and suggested ports.", &dialog);
    status->setWordWrap(true);
    layout->addWidget(status);

    auto *list = new QListWidget(&dialog);
    list->setSelectionMode(QAbstractItemView::SingleSelection);
    list->setUniformItemSizes(false);
    layout->addWidget(list, 1);

    auto *controls = new QHBoxLayout();
    auto *priorityLabel = new QLabel("Class", &dialog);
    auto *priority = makePriorityCombo(&dialog, "high");
    auto *btnRefresh = new QPushButton("Refresh", &dialog);
    auto *btnImport = new QPushButton("Import Selected", &dialog);
    controls->addWidget(priorityLabel);
    controls->addWidget(priority);
    controls->addStretch();
    controls->addWidget(btnRefresh);
    controls->addWidget(btnImport);
    layout->addLayout(controls);

    auto selectedAppName = [list]() -> QString {
        QListWidgetItem *item = list->currentItem();
        return item ? item->data(Qt::UserRole).toString() : QString();
    };

    auto updateStatus = [&]() {
        const QString friendlyName = selectedAppName();
        if (friendlyName.isEmpty()) {
            status->setText(probeApps_.isEmpty()
                            ? "No probe data loaded. Press Refresh."
                            : QString("Detected %1 app(s). Select one to import.").arg(probeApps_.size()));
            btnImport->setEnabled(false);
            return;
        }

        const auto it = probeApps_.constFind(friendlyName);
        if (it == probeApps_.constEnd()) {
            status->setText("Selected: " + friendlyName);
            btnImport->setEnabled(true);
            return;
        }

        QStringList ports;
        for (int port : it.value().interestingPorts)
            ports << QString::number(port);

        const QString pidText = pidsToCsv(it.value().pids);

        status->setText(QString("Selected: %1 — suggested ports: %2 — PIDs: %3")
                            .arg(friendlyName,
                                 ports.isEmpty() ? QString("(none)") : ports.join(", "),
                                 pidText.isEmpty() ? QString("(none)") : pidText));
        btnImport->setText("Import Selected");
        btnImport->setEnabled(!ports.isEmpty());
    };

    auto refillList = [&]() {
        const QString previous = selectedAppName();
        list->clear();

        QList<ProbeAppEntry> apps = probeApps_.values();
        std::sort(apps.begin(), apps.end(), [](const ProbeAppEntry &a, const ProbeAppEntry &b) {
            return a.friendlyName.toLower() < b.friendlyName.toLower();
        });

        int restoreRow = -1;
        for (int i = 0; i < apps.size(); ++i) {
            const ProbeAppEntry &app = apps.at(i);
            QStringList ports;
            for (int port : app.interestingPorts)
                ports << QString::number(port);

            const int shown = std::min<int>(5, ports.size());
            QString subtitle = ports.isEmpty() ? "no suggested ports" : ports.mid(0, shown).join(", ");
            if (ports.size() > shown)
                subtitle += QString("  +%1").arg(ports.size() - shown);

            auto *item = new QListWidgetItem(QString("%1\n%2").arg(app.friendlyName, subtitle));
            item->setData(Qt::UserRole, app.friendlyName);
            item->setSizeHint(QSize(0, 54));
            const QString pidText = pidsToCsv(app.pids);
            item->setToolTip(QString("%1\nKind: %2\nProtocols: %3\nPorts: %4\nPIDs: %5")
                                 .arg(app.friendlyName,
                                      app.kind,
                                      app.protocols.join('/'),
                                      ports.isEmpty() ? QString("(none)") : ports.join(", "),
                                      pidText.isEmpty() ? QString("(none)") : pidText));
            list->addItem(item);

            if (!previous.isEmpty() && previous == app.friendlyName)
                restoreRow = i;
        }

        if (list->count() > 0)
            list->setCurrentRow(restoreRow >= 0 ? restoreRow : 0);

        updateStatus();
    };

    connect(list, &QListWidget::currentItemChanged, &dialog,
            [&](QListWidgetItem *, QListWidgetItem *) { updateStatus(); });

    connect(priority, &QComboBox::currentTextChanged, &dialog,
            [&](const QString &) { updateStatus(); });

    auto runSelectedAction = [&]() {
        const QString friendlyName = selectedAppName();
        if (friendlyName.isEmpty())
            return;

        const QString action = priority->currentText().trimmed().toLower();
        const int added = appendDetectedRulesForApp(friendlyName, action);
        if (added > 0)
            QMessageBox::information(&dialog, "Import App Ports",
                                     QString("Imported %1 new rule(s) from %2.").arg(added).arg(friendlyName));
        else if (added == 0)
            QMessageBox::information(&dialog, "Import App Ports",
                                     "Those ports are already in the HTB rules.");
        updateStatus();
    };

    connect(list, &QListWidget::itemDoubleClicked, &dialog,
            [&](QListWidgetItem *) { runSelectedAction(); });

    connect(btnRefresh, &QPushButton::clicked, &dialog, [&]() {
        refreshProbeData();
        refillList();
    });

    connect(btnImport, &QPushButton::clicked, &dialog, [&]() {
        runSelectedAction();
    });

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, Qt::Horizontal, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (probeApps_.isEmpty())
        refreshProbeData();
    refillList();

    dialog.exec();
}


void MainWindow::showAppBlockerPopup()
{
    if (selectedProfileId_ <= 0) {
        logLine("Select a profile before opening App Blocker.");
        return;
    }

    QDialog dialog(this);
    dialog.setWindowTitle("App Blocker");
    dialog.resize(820, 580);

    auto *layout = new QVBoxLayout(&dialog);
    layout->setContentsMargins(16, 16, 16, 16);
    layout->setSpacing(12);

    auto *status = new QLabel(
        "Refresh to list running apps. Press Status to read current app-block rules and update the indicators. "
        "Red = blocked, blue = LAN-only, green = allowed.",
        &dialog);
    status->setWordWrap(true);
    layout->addWidget(status);

    auto *list = new QListWidget(&dialog);
    list->setSelectionMode(QAbstractItemView::SingleSelection);
    list->setUniformItemSizes(false);
    list->setIconSize(QSize(18, 18));
    layout->addWidget(list, 1);

    auto *manualForm = new QFormLayout();
    auto *manualName = new QLineEdit(&dialog);
    manualName->setPlaceholderText("Selected app name, or type a blocked app name to unblock");
    manualForm->addRow("App name", manualName);

    auto *mode = new QComboBox(&dialog);
    mode->addItem("Block internet", "block");
    mode->addItem("Allow LAN only", "lan");
    mode->setMinimumWidth(160);
    manualForm->addRow("Block mode", mode);
    layout->addLayout(manualForm);

    auto *controls = new QHBoxLayout();
    auto *btnRefresh = new QPushButton("Refresh Running Apps", &dialog);
    auto *btnBlock = new QPushButton("Block Selected", &dialog);
    auto *btnUnblock = new QPushButton("Unblock App", &dialog);
    auto *btnStatus = new QPushButton("Status", &dialog);
    auto *btnClearAll = new QPushButton("Clear All Blocks", &dialog);
    controls->addWidget(btnRefresh);
    controls->addWidget(btnBlock);
    controls->addWidget(btnUnblock);
    controls->addStretch();
    controls->addWidget(btnStatus);
    controls->addWidget(btnClearAll);
    layout->addLayout(controls);

    QHash<QString, QString> appBlockModes;
    bool statusLoadedFromHelper = false;

    auto normalizeAppName = [](const QString &name) -> QString {
        return name.trimmed().toLower();
    };

    auto statusModeForApp = [&](const QString &name) -> QString {
        const QString key = normalizeAppName(name);
        if (key.isEmpty())
            return QStringLiteral("unknown");
        const auto it = appBlockModes.constFind(key);
        if (it != appBlockModes.constEnd())
            return it.value();
        return statusLoadedFromHelper ? QStringLiteral("allowed") : QStringLiteral("unknown");
    };

    auto statusLabelForMode = [](const QString &state) -> QString {
        if (state == QLatin1String("block"))
            return QStringLiteral("Blocked");
        if (state == QLatin1String("lan"))
            return QStringLiteral("LAN only");
        if (state == QLatin1String("allowed"))
            return QStringLiteral("Allowed");
        return QStringLiteral("Status unknown");
    };

    auto statusColorForMode = [](const QString &state) -> QString {
        if (state == QLatin1String("block"))
            return QStringLiteral("#ef4444");       // red
        if (state == QLatin1String("lan"))
            return QStringLiteral("#3b82f6");       // blue
        if (state == QLatin1String("allowed"))
            return QStringLiteral("#22c55e");       // green
        return QStringLiteral("#9ca3af");           // gray / not checked yet
    };

    auto selectedAppName = [list]() -> QString {
        QListWidgetItem *item = list->currentItem();
        return item ? item->data(Qt::UserRole).toString() : QString();
    };

    auto selectedOrTypedAppName = [&]() -> QString {
        const QString typed = manualName->text().trimmed();
        if (!typed.isEmpty())
            return typed;
        return selectedAppName();
    };

    std::function<void()> updateStatus;
    std::function<void()> refillList;

    auto parseAppBlockStatusJson = [&](const QString &rawOutput, QString *errorOut) -> bool {
        QString jsonText = rawOutput.trimmed();
        const int firstBrace = jsonText.indexOf('{');
        const int lastBrace = jsonText.lastIndexOf('}');
        if (firstBrace >= 0 && lastBrace > firstBrace)
            jsonText = jsonText.mid(firstBrace, lastBrace - firstBrace + 1);

        QJsonParseError parseError;
        const QJsonDocument doc = QJsonDocument::fromJson(jsonText.toUtf8(), &parseError);
        if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
            if (errorOut) {
                *errorOut = QString("Could not parse app-block JSON status: %1")
                .arg(parseError.errorString());
            }
            return false;
        }

        appBlockModes.clear();
        const QJsonArray rules = doc.object().value("rules").toArray();
        for (const QJsonValue &value : rules) {
            const QJsonObject obj = value.toObject();
            const QString appName = obj.value("appName").toString().trimmed();
            const QString ruleMode = obj.value("mode").toString().trimmed().toLower();
            if (appName.isEmpty())
                continue;
            if (ruleMode == QLatin1String("lan"))
                appBlockModes.insert(normalizeAppName(appName), QStringLiteral("lan"));
            else
                appBlockModes.insert(normalizeAppName(appName), QStringLiteral("block"));
        }

        statusLoadedFromHelper = true;
        return true;
    };

    auto runAppBlockCommand = [&](const QStringList &args,
                                  const QString &description,
                                  std::function<void(bool, const QString&, const QString&)> finished = {}) {
        auto *p = new QProcess(&dialog);

        QStringList pkArgs;
        pkArgs << NETOPHELPER_PATH;
        pkArgs << args;

        logLine("Running: pkexec " + pkArgs.join(' '));
        status->setText(description + "...");

        btnRefresh->setEnabled(false);
        btnBlock->setEnabled(false);
        btnUnblock->setEnabled(false);
        btnStatus->setEnabled(false);
        btnClearAll->setEnabled(false);

        auto restoreButtons = [&]() {
            btnRefresh->setEnabled(true);
            btnStatus->setEnabled(true);
            btnClearAll->setEnabled(true);
            if (updateStatus)
                updateStatus();
        };

        connect(p,
                qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                &dialog,
                [&, p, finished, restoreButtons](int code, QProcess::ExitStatus st) mutable {
                    const QString out = QString::fromUtf8(p->readAllStandardOutput()).trimmed();
                    const QString err = QString::fromUtf8(p->readAllStandardError()).trimmed();
                    const bool ok = (st == QProcess::NormalExit && code == 0);

                    if (!out.isEmpty())
                        logLine(out);
                    if (!err.isEmpty())
                        logLine(err);

                    logLine(QString("Finished: exitCode=%1 (%2)")
                                .arg(code)
                                .arg(st == QProcess::NormalExit ? "NormalExit" : "CrashExit"));

                    if (finished)
                        finished(ok, out, err);

                    restoreButtons();
                    p->deleteLater();
                });

        p->start("pkexec", pkArgs);
        if (!p->waitForStarted(2000)) {
            const QString err = "ERROR: failed to start pkexec.";
            logLine(err);
            if (finished)
                finished(false, QString(), err);
            restoreButtons();
            p->deleteLater();
        }
    };

    updateStatus = [&]() {
        const QString friendlyName = selectedAppName();
        const QString typedName = manualName->text().trimmed();
        const QString visibleName = !friendlyName.isEmpty() ? friendlyName : typedName;

        if (visibleName.isEmpty()) {
            status->setText(probeApps_.isEmpty()
                            ? "No probe data loaded. Press Refresh Running Apps. Press Status to load block indicators."
                            : QString("Detected %1 running app(s). Press Status to update indicators.").arg(probeApps_.size()));
            btnBlock->setEnabled(false);
            btnUnblock->setEnabled(false);
            return;
        }

        const QString appState = statusModeForApp(visibleName);
        const QString appStatus = statusLabelForMode(appState);

        if (friendlyName.isEmpty()) {
            status->setText(QString("Typed app: %1 — status: %2")
                                .arg(visibleName, appStatus));
            btnBlock->setEnabled(false);
            btnUnblock->setEnabled(true);
            return;
        }

        const auto it = probeApps_.constFind(friendlyName);
        if (it == probeApps_.constEnd()) {
            status->setText(QString("Selected: %1 — status: %2")
                                .arg(friendlyName, appStatus));
            btnBlock->setEnabled(false);
            btnUnblock->setEnabled(true);
            return;
        }

        QStringList ports;
        for (int port : it.value().interestingPorts)
            ports << QString::number(port);

        const QString pidText = pidsToCsv(it.value().pids);
        status->setText(QString("Selected: %1 — status: %2 — PIDs: %3 — suggested ports: %4")
                            .arg(friendlyName,
                                 appStatus,
                                 pidText.isEmpty() ? QString("(none)") : pidText,
                                 ports.isEmpty() ? QString("(none)") : ports.join(", ")));
        btnBlock->setEnabled(!pidText.isEmpty());
        btnUnblock->setEnabled(true);
    };

    refillList = [&]() {
        const QString previous = selectedAppName();
        list->clear();

        QList<ProbeAppEntry> apps = probeApps_.values();
        std::sort(apps.begin(), apps.end(), [](const ProbeAppEntry &a, const ProbeAppEntry &b) {
            return a.friendlyName.toLower() < b.friendlyName.toLower();
        });

        int restoreRow = -1;
        for (int i = 0; i < apps.size(); ++i) {
            const ProbeAppEntry &app = apps.at(i);
            QStringList ports;
            for (int port : app.interestingPorts)
                ports << QString::number(port);

            const QString pidText = pidsToCsv(app.pids);
            const QString appState = statusModeForApp(app.friendlyName);
            const QString appStatus = statusLabelForMode(appState);

            QString subtitle = appStatus;
            subtitle += " — ";
            subtitle += pidText.isEmpty() ? "no PID detected" : "PIDs: " + pidText;
            if (!ports.isEmpty()) {
                const int shown = std::min<int>(4, ports.size());
                subtitle += "   ports: " + ports.mid(0, shown).join(", ");
                if (ports.size() > shown)
                    subtitle += QString("  +%1").arg(ports.size() - shown);
            }

            auto *item = new QListWidgetItem();
            item->setData(Qt::UserRole, app.friendlyName);
            item->setSizeHint(QSize(0, 66));
            item->setToolTip(QString("%1\nStatus: %2\nKind: %3\nProtocols: %4\nPorts: %5\nPIDs: %6")
                                 .arg(app.friendlyName,
                                      appStatus,
                                      app.kind,
                                      app.protocols.join('/'),
                                      ports.isEmpty() ? QString("(none)") : ports.join(", "),
                                      pidText.isEmpty() ? QString("(none)") : pidText));
            list->addItem(item);

            auto *row = new QWidget(list);
            auto *rowLayout = new QHBoxLayout(row);
            rowLayout->setContentsMargins(10, 7, 10, 7);
            rowLayout->setSpacing(10);

            auto *textLayout = new QVBoxLayout();
            textLayout->setContentsMargins(0, 0, 0, 0);
            textLayout->setSpacing(2);

            auto *nameLabel = new QLabel(app.friendlyName, row);
            nameLabel->setTextInteractionFlags(Qt::NoTextInteraction);
            nameLabel->setStyleSheet(QStringLiteral("font-weight: 600;"));

            auto *subtitleLabel = new QLabel(subtitle, row);
            subtitleLabel->setTextInteractionFlags(Qt::NoTextInteraction);
            subtitleLabel->setWordWrap(false);

            textLayout->addWidget(nameLabel);
            textLayout->addWidget(subtitleLabel);

            auto *dot = new QLabel(QStringLiteral("●"), row);
            dot->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
            dot->setFixedWidth(30);
            dot->setToolTip(appStatus);
            dot->setStyleSheet(QStringLiteral("font-size: 22px; font-weight: 700; color: %1;")
                                   .arg(statusColorForMode(appState)));

            rowLayout->addLayout(textLayout, 1);
            rowLayout->addWidget(dot, 0, Qt::AlignRight | Qt::AlignVCenter);

            list->setItemWidget(item, row);

            if (!previous.isEmpty() && previous == app.friendlyName)
                restoreRow = i;
        }

        if (list->count() > 0)
            list->setCurrentRow(restoreRow >= 0 ? restoreRow : 0);

        updateStatus();
    };

    auto refreshBlockStatusFromHelper = [&]() {
        runAppBlockCommand(QStringList() << "--app-block-status" << "--json",
                           "Reading app-block status",
                           [&](bool ok, const QString &out, const QString &err) {
                               if (!ok) {
                                   status->setText("Failed to read app-block status. See log for details.");
                                   Q_UNUSED(err);
                                   return;
                               }

                               QString parseError;
                               if (!parseAppBlockStatusJson(out, &parseError)) {
                                   status->setText(parseError);
                                   logLine(parseError);
                                   return;
                               }

                               refillList();
                               const int count = appBlockModes.size();
                               status->setText(QString("Status updated: %1 blocked/LAN-only app rule(s) loaded. Green means no active block rule.")
                                                   .arg(count));
                           });
    };

    auto blockSelected = [&]() {
        const QString friendlyName = selectedAppName();
        if (friendlyName.isEmpty()) {
            QMessageBox::warning(&dialog, "Block App", "Select a running app first.");
            return;
        }

        const auto it = probeApps_.constFind(friendlyName);
        if (it == probeApps_.constEnd()) {
            QMessageBox::warning(&dialog, "Block App", "The selected app is no longer in probe data. Refresh and try again.");
            return;
        }

        const QString pidCsv = pidsToCsv(it.value().pids);
        if (pidCsv.isEmpty()) {
            QMessageBox::warning(&dialog,
                                 "Block App",
                                 "No PID was detected for this app. Refresh the app list while the app is running, then try again.");
            return;
        }

        const QString blockMode = mode->currentData().toString();
        runAppBlockCommand(QStringList()
                               << "--app-block-add"
                               << "--app-name" << friendlyName
                               << "--pids" << pidCsv
                               << "--app-block-mode" << blockMode,
                           blockMode == "lan" ? "Applying LAN-only app rule" : "Applying app internet block",
                           [&, friendlyName, blockMode, pidCsv](bool ok, const QString &, const QString &) {
                               if (!ok) {
                                   status->setText("Failed to apply app block. See log for details.");
                                   return;
                               }

                               appBlockModes.insert(normalizeAppName(friendlyName), blockMode);
                               refillList();
                               status->setText(QString("%1 is now shown as %2. Press Status to verify from NetOpHelper.")
                                                   .arg(friendlyName, statusLabelForMode(blockMode)));
                               logLine(QString("Requested %1 app block for %2 (PID(s): %3).")
                                           .arg(blockMode == "lan" ? "LAN-only" : "internet",
                                                friendlyName,
                                                pidCsv));
                           });
    };

    connect(list, &QListWidget::currentItemChanged, &dialog,
            [&](QListWidgetItem *, QListWidgetItem *) {
                const QString friendlyName = selectedAppName();
                if (!friendlyName.isEmpty())
                    manualName->setText(friendlyName);
                updateStatus();
            });

    connect(list, &QListWidget::itemDoubleClicked, &dialog,
            [&](QListWidgetItem *) { blockSelected(); });

    connect(manualName, &QLineEdit::textChanged, &dialog,
            [&](const QString &) { updateStatus(); });

    connect(btnRefresh, &QPushButton::clicked, &dialog, [&]() {
        refreshProbeData();
        refillList();
    });

    connect(btnBlock, &QPushButton::clicked, &dialog, [&]() {
        blockSelected();
    });

    connect(btnUnblock, &QPushButton::clicked, &dialog, [&]() {
        const QString appName = selectedOrTypedAppName();
        if (appName.trimmed().isEmpty()) {
            QMessageBox::warning(&dialog, "Unblock App", "Choose an app or type an app name first.");
            return;
        }

        runAppBlockCommand(QStringList()
                               << "--app-block-remove"
                               << "--app-name" << appName,
                           "Removing app block",
                           [&, appName](bool ok, const QString &, const QString &) {
                               if (!ok) {
                                   status->setText("Failed to remove app block. See log for details.");
                                   return;
                               }

                               appBlockModes.insert(normalizeAppName(appName), QStringLiteral("allowed"));
                               refillList();
                               status->setText(appName + " is now shown as Allowed. Press Status to verify from NetOpHelper.");
                           });
    });

    connect(btnStatus, &QPushButton::clicked, &dialog, [&]() {
        refreshBlockStatusFromHelper();
    });

    connect(btnClearAll, &QPushButton::clicked, &dialog, [&]() {
        const auto answer = QMessageBox::question(&dialog,
                                                  "Clear All App Blocks",
                                                  "Remove all NetOptimizer app-block rules?",
                                                  QMessageBox::Yes | QMessageBox::No,
                                                  QMessageBox::No);
        if (answer != QMessageBox::Yes)
            return;

        runAppBlockCommand(QStringList() << "--app-block-clear",
                           "Clearing all app-block rules",
                           [&](bool ok, const QString &, const QString &) {
                               if (!ok) {
                                   status->setText("Failed to clear app blocks. See log for details.");
                                   return;
                               }

                               appBlockModes.clear();
                               statusLoadedFromHelper = true;
                               refillList();
                               status->setText("All app-block rules cleared. All listed apps are shown as Allowed.");
                               logLine("Requested clearing all app block rules.");
                           });
    });

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, Qt::Horizontal, &dialog);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

    if (probeApps_.isEmpty())
        refreshProbeData();
    refillList();

    dialog.exec();
}

