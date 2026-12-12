// Copyright 2026 59k GmbH
// SPDX-License-Identifier: Apache-2.0

// ScanSession: the transport-agnostic state machine between a ScanBackend
// and the QML views. The unit slots drive it through an in-test FakeBackend
// (D-18: the session only ever sees the abstract seam). The integration
// slots run the same session over the real QProcess transport against
// cysec-fake-engine.

#include "exporter.h"
#include "hostmodel.h"
#include "logmodel.h"
#include "processscanbackend.h"
#include "scanbackend.h"
#include "scanevent.h"
#include "scansession.h"

#include <QDateTime>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QUrl>
#include <QtTest>

#ifndef CYSEC_FAKE_ENGINE_PATH
#error "tst_session needs the cysec-fake-engine target"
#endif

namespace {

const char *const kFakeEnv[] = {
    "FAKE_ENGINE_FIXTURE",      "FAKE_ENGINE_PAYLOAD",      "FAKE_ENGINE_CANCEL_PAYLOAD",
    "FAKE_ENGINE_DELAY_MS",     "FAKE_ENGINE_HOLD_MS",      "FAKE_ENGINE_EXIT_CODE",
    "FAKE_ENGINE_IGNORE_STDIN", "FAKE_ENGINE_STDERR_BYTES", "FAKE_ENGINE_ARGV_OUT",
    "FAKE_ENGINE_PID_OUT",      "FAKE_ENGINE_DESCRIBE",     "CYSEC_SCANNER_BIN",
};

void setEnv(const char *name, const QString &value)
{
    qputenv(name, value.toLocal8Bit());
}

// Minimal RFC 4180 reader: quoted fields, doubled quotes, CRLF records.
QList<QStringList> parseCsv(const QString &text)
{
    QList<QStringList> rows;
    QStringList row;
    QString field;
    bool quoted = false;
    for (qsizetype i = 0; i < text.size(); ++i) {
        const QChar c = text.at(i);
        if (quoted) {
            if (c == u'"') {
                if (i + 1 < text.size() && text.at(i + 1) == u'"') {
                    field += u'"';
                    ++i;
                } else {
                    quoted = false;
                }
            } else {
                field += c;
            }
            continue;
        }
        if (c == u'"') {
            quoted = true;
        } else if (c == u',') {
            row << field;
            field.clear();
        } else if (c == u'\r' && i + 1 < text.size() && text.at(i + 1) == u'\n') {
            row << field;
            field.clear();
            rows << row;
            row.clear();
            ++i;
        } else {
            field += c;
        }
    }
    if (!field.isEmpty() || !row.isEmpty()) {
        row << field;
        rows << row;
    }
    return rows;
}

QString fixture(const char *name)
{
    return QStringLiteral(CYSEC_GUI_FIXTURES_DIR "/") + QLatin1StringView(name);
}

ScanEvent agentStart(const QString &agent)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::AgentStart;
    ev.agent = agent;
    return ev;
}

ScanEvent agentDone(const QString &agent)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::AgentDone;
    ev.agent = agent;
    return ev;
}

ScanEvent stageProgress(const QString &agent, int done, int total)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::StageProgress;
    ev.agent = agent;
    ev.done = done;
    ev.total = total;
    return ev;
}

ScanEvent hostEvent(const QString &ip)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::Host;
    ev.host.ip = ip;
    ev.host.externalId = QStringLiteral("ip:") + ip;
    return ev;
}

ScanEvent logEvent(const QString &level, const QString &message)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::Log;
    ev.logLevel = level;
    ev.logMessage = message;
    return ev;
}

ScanEvent scanStart(bool unprivilegedIcmp, bool arpCache = true, bool systemPing = true)
{
    ScanEvent ev;
    ev.kind = ScanEventKind::ScanStart;
    ev.scope = {QStringLiteral("192.0.2.0/24")};
    ev.stages = {QStringLiteral("discovery"), QStringLiteral("port"),
                 QStringLiteral("fingerprint")};
    ev.hasCapabilities = true;
    ev.capUnprivilegedIcmp = unprivilegedIcmp;
    ev.capSystemPing = systemPing;
    ev.capArpCache = arpCache;
    return ev;
}

int payloadAssetCount(const char *name)
{
    QFile f(fixture(name));
    if (!f.open(QIODevice::ReadOnly))
        return -1;
    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    return int(doc.object().value(QStringLiteral("assets")).toArray().size());
}

} // namespace

// Records calls and lets the test emit the backend signals by hand.
class FakeBackend : public ScanBackend
{
    Q_OBJECT

public:
    using ScanBackend::ScanBackend;

    void start(const ScanRequest &request) override
    {
        ++startCalls;
        lastRequest = request;
        running = true;
    }
    void requestStop() override { ++stopCalls; }
    bool isRunning() const override { return running; }
    QStringList diagnosticsTail() const override { return tail; }

    void emitEvent(const ScanEvent &ev) { emit eventReceived(ev); }
    void emitFinished(EndStatus status, int code, const QString &path)
    {
        running = false;
        emit finished(status, code, path);
    }
    void emitFailedToStart(StartError error)
    {
        running = false;
        emit failedToStart(error);
    }
    void emitRunAttached(const QString &runId, double startedAtTs)
    {
        running = true;
        emit runAttached(runId, startedAtTs);
    }

    int startCalls = 0;
    int stopCalls = 0;
    bool running = false;
    ScanRequest lastRequest;
    QStringList tail;
};

class TstSession : public QObject
{
    Q_OBJECT

private slots:
    void init();
    void cleanup();

    void initialState();
    void startBuildsRequestAndClears();
    void startWhileRunningIgnored();
    void authorisedPublicScopeSetsOverride();
    void privateScopeNeverCarriesOverride();
    void failedExitTwoScopeRefused();
    void capabilitiesFromScanStart();
    void arpCacheFromScanStart();
    void stageProgressFromEvents();
    void stageMappingExtraAgents();
    void hostEventsCountAfterFlush();
    void logWarningCounted();
    void stopTransitionsOnce();
    void cancelledWithPayloadIsPartial();
    void completedIsNotPartial();
    void completedButPayloadCancelledIsPartial();
    void failedNonZeroKeepsHosts();
    void failedExitTwoRejectedInput();
    void failureDetailCapped();
    void failedToStartEngineNotFound();
    void failedToStartEngineFailed();
    void killedWithoutPayloadKeepsHosts();
    void elapsedRunsAndFreezes();
    void unexportedResultsFlag();
    void discardResultsReturnsToIdle();
    void newScanClearsPreviousResults();
    void setBackendSwapsConnections();

    // A run the session did not start (local IPC host).
    void attachEntersRunning();
    void attachSameRunKeepsModels();
    void attachNewRunResets();
    void newStartErrorsMapped_data();
    void newStartErrorsMapped();
    void finishedWithoutPayloadPath();

    // Session + real transport against cysec-fake-engine.
    void integrationCompleted();
    void integrationRealLanCapture();
    void integrationCooperativeStop();
    void integrationStubbornKill();
    void integrationCsvExportFromLiveHosts();

private:
    // Runs a scan whose engine ignores the cancel request, so stop() ends in
    // a kill with no payload. Leaves the session Partial.
    void runStubbornToPartial(ScanSession &session, ProcessScanBackend &backend);

    QTemporaryDir m_scratch;
};

void TstSession::initialState()
{
    ScanSession s;
    QCOMPARE(s.state(), ScanSession::Idle);
    QCOMPARE(s.currentStageIndex(), -1);
    QCOMPARE(s.hostsFound(), 0);
    QVERIFY(!s.capabilitiesKnown());
    QVERIFY(!s.hasPayload());
    QVERIFY(!s.partial());
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    QVERIFY(!s.hasUnexportedResults());
    QVERIFY(s.hosts());
    QVERIFY(s.log());
}

void TstSession::startBuildsRequestAndClears()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    // Leftovers from a previous scan.
    s.hosts()->upsert(hostEvent(QStringLiteral("192.0.2.99")).host);
    s.hosts()->flushNow();
    s.log()->append(QStringLiteral("warn"), QStringLiteral("old"));
    QCOMPARE(s.hosts()->count(), 1);

    QSignalSpy stateSpy(&s, &ScanSession::stateChanged);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QCOMPARE(b.startCalls, 1);
    QCOMPARE(b.lastRequest.cidrs, QStringList{QStringLiteral("192.0.2.0/24")});
    QVERIFY(b.lastRequest.portSpec.isEmpty());
    QVERIFY(!b.lastRequest.probeFragile);
    QCOMPARE(s.state(), ScanSession::Running);
    QVERIFY(stateSpy.count() >= 1);
    QCOMPARE(s.hosts()->count(), 0);
    QCOMPARE(s.log()->count(), 0);
    QCOMPARE(s.log()->warningCount(), 0);
    QCOMPARE(s.scope(), QStringList{QStringLiteral("192.0.2.0/24")});

    // A whitespace-only port spec is omitted (the engine rejects it).
    FakeBackend b2;
    ScanSession s2;
    s2.setBackend(&b2);
    s2.start({QStringLiteral("198.51.100.7/32")}, QStringLiteral("  22,80 "), true);
    QCOMPARE(b2.lastRequest.portSpec, QStringLiteral("22,80"));
    QVERIFY(b2.lastRequest.probeFragile);
}

void TstSession::startWhileRunningIgnored()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    s.start({QStringLiteral("198.51.100.0/24")}, QString(), false);
    QCOMPARE(b.startCalls, 1);
    QCOMPARE(b.lastRequest.cidrs, QStringList{QStringLiteral("192.0.2.0/24")});
    s.stop();
    QCOMPARE(s.state(), ScanSession::Stopping);
    s.start({QStringLiteral("198.51.100.0/24")}, QString(), false);
    QCOMPARE(b.startCalls, 1);
}

void TstSession::capabilitiesFromScanStart()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QSignalSpy caps(&s, &ScanSession::capabilitiesChanged);
    b.emitEvent(scanStart(false));
    QVERIFY(s.capabilitiesKnown());
    QVERIFY(!s.unprivilegedIcmp());
    QVERIFY(s.systemPing());
    QCOMPARE(caps.count(), 1);

    // Same values again: no change notification.
    b.emitEvent(scanStart(false));
    QCOMPARE(caps.count(), 1);
}

// The run's arp_cache flag (false when macOS hides the neighbour cache) is
// exposed so the view can explain an empty MAC column, and reset on a new scan.
void TstSession::arpCacheFromScanStart()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    QVERIFY(!s.arpCache());
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QSignalSpy caps(&s, &ScanSession::capabilitiesChanged);
    b.emitEvent(scanStart(true, true));
    QVERIFY(s.arpCache());
    QCOMPARE(caps.count(), 1);

    // Only the ARP flag changes: still one notification for the change.
    b.emitEvent(scanStart(true, false));
    QVERIFY(!s.arpCache());
    QCOMPARE(caps.count(), 2);
}

void TstSession::stageProgressFromEvents()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(agentStart(QStringLiteral("discovery")));
    QCOMPARE(s.currentStageIndex(), 0);
    QCOMPARE(s.currentStage(), QStringLiteral("discovery"));
    b.emitEvent(agentDone(QStringLiteral("discovery")));

    b.emitEvent(agentStart(QStringLiteral("port")));
    QCOMPARE(s.currentStageIndex(), 1);
    QCOMPARE(s.stageDone(), 0);
    QCOMPARE(s.stageTotal(), 0);
    b.emitEvent(stageProgress(QStringLiteral("port"), 50, 200));
    QCOMPARE(s.currentStageIndex(), 1);
    QCOMPARE(s.stageDone(), 50);
    QCOMPARE(s.stageTotal(), 200);

    // Progress for an agent that is not the current one is ignored.
    b.emitEvent(stageProgress(QStringLiteral("discovery"), 1, 2));
    QCOMPARE(s.stageDone(), 50);
    QCOMPARE(s.stageTotal(), 200);

    b.emitEvent(agentDone(QStringLiteral("port")));
    QCOMPARE(s.stageDone(), 200);
    QCOMPARE(s.stageTotal(), 200);
}

void TstSession::stageMappingExtraAgents()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(agentStart(QStringLiteral("fingerprint")));
    QCOMPARE(s.currentStageIndex(), 2);
    b.emitEvent(agentStart(QStringLiteral("extra0")));
    QCOMPARE(s.currentStageIndex(), 2);
    QCOMPARE(s.currentStage(), QStringLiteral("extra0"));

    // Legacy and unknown kinds are tolerated without touching progress.
    ScanEvent legacy;
    legacy.kind = ScanEventKind::PhaseStart;
    b.emitEvent(legacy);
    ScanEvent unknown;
    unknown.kind = ScanEventKind::Unknown;
    b.emitEvent(unknown);
    QCOMPARE(s.currentStageIndex(), 2);
    QCOMPARE(s.state(), ScanSession::Running);
}

void TstSession::hostEventsCountAfterFlush()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QSignalSpy found(&s, &ScanSession::hostsFoundChanged);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.11")));
    s.hosts()->flushNow();
    QCOMPARE(s.hostsFound(), 2);
    QVERIFY(found.count() >= 1);
}

void TstSession::logWarningCounted()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(logEvent(QStringLiteral("warn"), QStringLiteral("host did not answer")));
    QCOMPARE(s.log()->count(), 1);
    QCOMPARE(s.log()->warningCount(), 1);
}

void TstSession::stopTransitionsOnce()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.stop(); // idle: nothing to stop
    QCOMPARE(b.stopCalls, 0);
    QCOMPARE(s.state(), ScanSession::Idle);

    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    s.stop();
    QCOMPARE(s.state(), ScanSession::Stopping);
    QCOMPARE(b.stopCalls, 1);
    s.stop();
    QCOMPARE(b.stopCalls, 1);
}

void TstSession::cancelledWithPayloadIsPartial()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.11")));
    s.hosts()->flushNow();
    s.stop();

    QSignalSpy reconciled(&s, &ScanSession::reconciled);
    QSignalSpy payload(&s, &ScanSession::payloadChanged);
    b.emitFinished(ScanBackend::Cancelled, 130, fixture("payload-cancelled.json"));
    QCOMPARE(s.state(), ScanSession::Partial);
    QVERIFY(s.partial());
    QVERIFY(s.hasPayload());
    QCOMPARE(s.payloadPath(), fixture("payload-cancelled.json"));
    QCOMPARE(reconciled.count(), 1);
    QCOMPARE(reconciled.first().at(0).toBool(), true); // 192.0.2.11 removed
    QVERIFY(payload.count() >= 1);
    QCOMPARE(s.failure(), ScanSession::NoFailure);

    QCOMPARE(s.hosts()->count(), payloadAssetCount("payload-cancelled.json"));
    QCOMPARE(s.hostsFound(), s.hosts()->count());
    QCOMPARE(s.hosts()->hostAt(0).value(QStringLiteral("ip")).toString(),
             QStringLiteral("192.0.2.10"));
}

void TstSession::completedIsNotPartial()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(agentStart(QStringLiteral("port")));
    b.emitFinished(ScanBackend::Completed, 0, fixture("payload-complete.json"));
    QCOMPARE(s.state(), ScanSession::Completed);
    QVERIFY(!s.partial());
    QVERIFY(s.hasPayload());
    QCOMPARE(s.hosts()->count(), payloadAssetCount("payload-complete.json"));
    // A completed scan has run every stage.
    QCOMPARE(s.currentStageIndex(), 2);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    QCOMPARE(s.exitCode(), 0);
}

void TstSession::completedButPayloadCancelledIsPartial()
{
    // The payload's own marker wins over an exit status that claims success
    // (T-13-57: a partial result is never shown as complete).
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFinished(ScanBackend::Completed, 0, fixture("payload-cancelled.json"));
    QCOMPARE(s.state(), ScanSession::Partial);
    QVERIFY(s.partial());
}

void TstSession::failedNonZeroKeepsHosts()
{
    FakeBackend b;
    b.tail = {QStringLiteral("level=INFO msg=starting"), QStringLiteral("level=ERROR msg=boom"),
              QString()};
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.11")));

    QSignalSpy failure(&s, &ScanSession::failureChanged);
    b.emitFinished(ScanBackend::Failed, 1, QString());
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(s.failure(), ScanSession::EngineExitedNonZero);
    QCOMPARE(s.exitCode(), 1);
    QCOMPARE(s.failureDetail(), QStringLiteral("level=ERROR msg=boom"));
    QVERIFY(failure.count() >= 1);
    QVERIFY(!s.hasPayload());
    // Hosts received before the failure stay (pending ones are flushed).
    QCOMPARE(s.hosts()->count(), 2);
    QCOMPARE(s.hostsFound(), 2);
    QVERIFY(s.hasUnexportedResults());
}

void TstSession::failedExitTwoRejectedInput()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFinished(ScanBackend::Failed, 2, QString());
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(s.failure(), ScanSession::EngineRejectedInput);
    QCOMPARE(s.exitCode(), 2);
    QVERIFY(s.failureDetail().isEmpty());
}

void TstSession::authorisedPublicScopeSetsOverride()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    // Not ticked: the override is never set, even for public space.
    s.start({QStringLiteral("203.0.113.0/24")}, QString(), false);
    QVERIFY(!b.lastRequest.allowPublicScope);
    b.emitFinished(ScanBackend::Completed, 0, QString());

    s.start({QStringLiteral("10.0.0.0/24"), QStringLiteral("203.0.113.0/24")}, QString(), false,
            true);
    QVERIFY(b.lastRequest.allowPublicScope);
}

void TstSession::privateScopeNeverCarriesOverride()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    // A ticked private target outside the local subnet (a VPN 10.x range).
    s.start({QStringLiteral("10.8.0.0/16"), QStringLiteral("192.168.50.0/24")}, QString(),
            false, true);
    QCOMPARE(b.startCalls, 1);
    QVERIFY(!b.lastRequest.allowPublicScope);
}

void TstSession::failedExitTwoScopeRefused()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("203.0.113.0/24")}, QString(), false);
    b.tail = {QStringLiteral("time=2026-12-12T10:00:00Z level=ERROR msg=\"scope refused\" "
                             "refused=[203.0.113.0/24]")};
    b.emitFinished(ScanBackend::Failed, 2, QString());
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(s.failure(), ScanSession::ScopeRefused);
    QCOMPARE(s.exitCode(), 2);
}

void TstSession::failureDetailCapped()
{
    FakeBackend b;
    b.tail = {QString(400, QLatin1Char('x'))};
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFinished(ScanBackend::Failed, 1, QString());
    QCOMPARE(s.failureDetail().size(), 300);
}

void TstSession::failedToStartEngineNotFound()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFailedToStart(ScanBackend::EngineNotFound);
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(s.failure(), ScanSession::EngineNotFound);
    QCOMPARE(s.hosts()->count(), 0);
    QVERIFY(!s.hasUnexportedResults());
}

void TstSession::failedToStartEngineFailed()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFailedToStart(ScanBackend::EngineFailedToStart);
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(s.failure(), ScanSession::EngineFailedToStart);
}

void TstSession::killedWithoutPayloadKeepsHosts()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    s.stop();
    QSignalSpy reconciled(&s, &ScanSession::reconciled);
    b.emitFinished(ScanBackend::Cancelled, 9, QString());
    QCOMPARE(s.state(), ScanSession::Partial);
    QVERIFY(s.partial());
    QVERIFY(!s.hasPayload());
    QCOMPARE(reconciled.count(), 0);
    QCOMPARE(s.hosts()->count(), 1);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
}

void TstSession::elapsedRunsAndFreezes()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QCOMPARE(s.elapsedSeconds(), 0);
    QTRY_VERIFY_WITH_TIMEOUT(s.elapsedSeconds() > 0, 2500);
    b.emitFinished(ScanBackend::Completed, 0, fixture("payload-complete.json"));
    const int frozen = s.elapsedSeconds();
    QVERIFY(frozen >= 1);
    QTest::qWait(1300);
    QCOMPARE(s.elapsedSeconds(), frozen);
}

void TstSession::unexportedResultsFlag()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QVERIFY(!s.hasUnexportedResults());
    QSignalSpy exportState(&s, &ScanSession::exportStateChanged);
    b.emitFinished(ScanBackend::Completed, 0, fixture("payload-complete.json"));
    QVERIFY(s.hasUnexportedResults());
    QVERIFY(!s.resultsExported());
    QVERIFY(exportState.count() >= 1);

    s.markExported();
    QVERIFY(s.resultsExported());
    QVERIFY(!s.hasUnexportedResults());
}

void TstSession::discardResultsReturnsToIdle()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(logEvent(QStringLiteral("error"), QStringLiteral("x")));
    b.emitFinished(ScanBackend::Completed, 0, fixture("payload-complete.json"));
    QVERIFY(s.hosts()->count() > 0);

    s.discardResults();
    QCOMPARE(s.state(), ScanSession::Idle);
    QCOMPARE(s.hosts()->count(), 0);
    QCOMPARE(s.log()->count(), 0);
    QCOMPARE(s.hostsFound(), 0);
    QVERIFY(!s.hasPayload());
    QVERIFY(!s.partial());
    QVERIFY(!s.hasUnexportedResults());
    QCOMPARE(s.currentStageIndex(), -1);
}

void TstSession::newScanClearsPreviousResults()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(scanStart(true));
    b.emitFinished(ScanBackend::Failed, 1, QString());
    QCOMPARE(s.state(), ScanSession::Failed);

    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QCOMPARE(b.startCalls, 2);
    QCOMPARE(s.state(), ScanSession::Running);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    QCOMPARE(s.exitCode(), 0);
    QVERIFY(s.failureDetail().isEmpty());
    QVERIFY(!s.capabilitiesKnown());
    QCOMPARE(s.elapsedSeconds(), 0);
    QCOMPARE(s.currentStageIndex(), -1);
}

void TstSession::setBackendSwapsConnections()
{
    FakeBackend a;
    FakeBackend b;
    ScanSession s;
    QSignalSpy changed(&s, &ScanSession::backendChanged);
    s.setBackend(&a);
    s.setBackend(&b);
    QCOMPARE(changed.count(), 2);
    QCOMPARE(s.backend(), &b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QCOMPARE(a.startCalls, 0);
    QCOMPARE(b.startCalls, 1);
    // The old backend is disconnected.
    a.emitFinished(ScanBackend::Completed, 0, fixture("payload-complete.json"));
    QCOMPARE(s.state(), ScanSession::Running);

    // A destroyed backend is forgotten.
    {
        FakeBackend c;
        s.setBackend(&c);
    }
    QCOMPARE(s.backend(), nullptr);
}

static double secondsAgo(int seconds)
{
    return double(QDateTime::currentMSecsSinceEpoch()) / 1000.0 - seconds;
}

void TstSession::attachEntersRunning()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    // Leftovers from an earlier scan in this window.
    s.hosts()->upsert(hostEvent(QStringLiteral("192.0.2.99")).host);
    s.hosts()->flushNow();
    s.log()->append(QStringLiteral("warn"), QStringLiteral("old"));
    QCOMPARE(s.hosts()->count(), 1);

    b.emitRunAttached(QStringLiteral("r1"), secondsAgo(120));
    QCOMPARE(s.state(), ScanSession::Running);
    QCOMPARE(b.startCalls, 0);
    QCOMPARE(s.hosts()->count(), 0);
    QCOMPARE(s.log()->count(), 0);
    QCOMPARE(s.currentStageIndex(), -1);
    // Elapsed follows the run's own start, not the moment of attaching.
    QTRY_VERIFY_WITH_TIMEOUT(s.elapsedSeconds() >= 120, 500);
    QVERIFY(s.elapsedSeconds() < 125);

    // Events of the attached run are shown; stop cancels it.
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    s.hosts()->flushNow();
    QCOMPARE(s.hostsFound(), 1);
    s.stop();
    QCOMPARE(b.stopCalls, 1);
    QCOMPARE(s.state(), ScanSession::Stopping);
}

void TstSession::attachSameRunKeepsModels()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    const double t = secondsAgo(5);
    b.emitRunAttached(QStringLiteral("r1"), t);
    b.emitEvent(scanStart(true));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(logEvent(QStringLiteral("warn"), QStringLiteral("slow host")));
    b.emitEvent(stageProgress(QStringLiteral("discovery"), 3, 8));
    s.hosts()->flushNow();
    QCOMPARE(s.hostsFound(), 1);

    // A reconnect announces the same run again and replays its snapshot.
    QSignalSpy hostsReset(s.hosts(), &QAbstractItemModel::modelReset);
    b.emitRunAttached(QStringLiteral("r1"), t);
    QCOMPARE(s.state(), ScanSession::Running);
    QCOMPARE(hostsReset.count(), 0);
    QCOMPARE(s.log()->count(), 1);
    QVERIFY(s.capabilitiesKnown());
    QCOMPARE(s.stageDone(), 3);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.11")));
    s.hosts()->flushNow();
    QCOMPARE(s.hostsFound(), 2);
    QTRY_VERIFY_WITH_TIMEOUT(s.elapsedSeconds() >= 5, 500);
}

void TstSession::attachNewRunResets()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    b.emitRunAttached(QStringLiteral("r1"), secondsAgo(1));
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    b.emitEvent(logEvent(QStringLiteral("warn"), QStringLiteral("x")));
    b.emitFinished(ScanBackend::Completed, 0, QString());
    QCOMPARE(s.state(), ScanSession::Completed);
    QCOMPARE(s.hostsFound(), 1);
    QVERIFY(s.hasUnexportedResults());

    b.emitRunAttached(QStringLiteral("r2"), secondsAgo(0));
    QCOMPARE(s.state(), ScanSession::Running);
    QCOMPARE(s.hostsFound(), 0);
    QCOMPARE(s.log()->count(), 0);
    QVERIFY(!s.hasUnexportedResults());
    QVERIFY(!s.partial());
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    QVERIFY(s.elapsedSeconds() < 2);

    // A run the session starts itself is a new run too.
    b.emitFinished(ScanBackend::Completed, 0, QString());
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QCOMPARE(b.startCalls, 1);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.20")));
    s.hosts()->flushNow();
    b.emitRunAttached(QStringLiteral("r2"), secondsAgo(0));
    QCOMPARE(s.hostsFound(), 0);
}

void TstSession::newStartErrorsMapped_data()
{
    QTest::addColumn<int>("error");
    QTest::addColumn<int>("failure");
    QTest::newRow("service unavailable")
        << int(ScanBackend::ServiceUnavailable) << int(ScanSession::ServiceUnavailable);
    QTest::newRow("not authorized")
        << int(ScanBackend::NotAuthorized) << int(ScanSession::NotAuthorized);
    QTest::newRow("protocol mismatch")
        << int(ScanBackend::ProtocolMismatch) << int(ScanSession::ProtocolMismatch);
    QTest::newRow("server not trusted")
        << int(ScanBackend::ServerNotTrusted) << int(ScanSession::ServerNotTrusted);
}

void TstSession::newStartErrorsMapped()
{
    QFETCH(int, error);
    QFETCH(int, failure);
    // Existing values keep their numbers; new ones are appended.
    QCOMPARE(int(ScanBackend::EngineNotFound), 0);
    QCOMPARE(int(ScanBackend::EngineFailedToStart), 1);
    QCOMPARE(int(ScanSession::EngineRejectedInput), 4);

    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitFailedToStart(ScanBackend::StartError(error));
    QCOMPARE(s.state(), ScanSession::Failed);
    QCOMPARE(int(s.failure()), failure);
}

void TstSession::finishedWithoutPayloadPath()
{
    FakeBackend b;
    ScanSession s;
    s.setBackend(&b);
    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    b.emitEvent(hostEvent(QStringLiteral("192.0.2.10")));
    QSignalSpy reconciled(&s, &ScanSession::reconciled);
    // A run on a local service keeps its payload service-side.
    b.emitFinished(ScanBackend::Completed, 0, QString());
    QCOMPARE(s.state(), ScanSession::Completed);
    QVERIFY(!s.hasPayload());
    QVERIFY(s.payloadPath().isEmpty());
    QVERIFY(!s.partial());
    QCOMPARE(reconciled.count(), 0);
    QCOMPARE(s.hostsFound(), 1);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
}

void TstSession::init()
{
    QVERIFY(m_scratch.isValid());
    for (const char *name : kFakeEnv)
        qunsetenv(name);
}

void TstSession::cleanup()
{
    for (const char *name : kFakeEnv)
        qunsetenv(name);
}

void TstSession::integrationCompleted()
{
    setEnv("FAKE_ENGINE_FIXTURE", fixture("ndjson-detailed.ndjson"));
    setEnv("FAKE_ENGINE_PAYLOAD", fixture("payload-complete.json"));
    ProcessScanBackend backend;
    backend.setEnginePath(QStringLiteral(CYSEC_FAKE_ENGINE_PATH));
    ScanSession s;
    s.setBackend(&backend);

    int maxStage = -1;
    connect(&s, &ScanSession::progressChanged, &s,
            [&] { maxStage = qMax(maxStage, s.currentStageIndex()); });
    QSignalSpy reconciled(&s, &ScanSession::reconciled);

    s.start({QStringLiteral("192.0.2.0/24"), QStringLiteral("198.51.100.7/32")}, QString(),
            false);
    QCOMPARE(s.state(), ScanSession::Running);
    QTRY_COMPARE_WITH_TIMEOUT(s.state(), ScanSession::Completed, 5000);

    QVERIFY(!s.partial());
    QVERIFY(s.hasPayload());
    QCOMPARE(reconciled.count(), 1);
    QCOMPARE(s.hostsFound(), payloadAssetCount("payload-complete.json"));
    QCOMPARE(s.hosts()->count(), s.hostsFound());
    QCOMPARE(maxStage, 2);
    QVERIFY(s.capabilitiesKnown());
    QVERIFY(!s.unprivilegedIcmp());
    QCOMPARE(s.scope(),
             (QStringList{QStringLiteral("192.0.2.0/24"), QStringLiteral("198.51.100.7/32")}));
    QCOMPARE(s.log()->warningCount(), 1);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
}

void TstSession::integrationRealLanCapture()
{
    // A real /24 LAN scan, captured from the engine's detailed stream and
    // payload (addresses moved to 192.0.2.0/24, names neutralised). It has
    // the engine's real shape: discovery facts with an empty external_id
    // first, then "ip:" re-keyed facts with names, services and OS guesses,
    // and a payload with classification_evidence, null fields and
    // network_aliases. Every host and every name must survive the live
    // stream and the final reconcile (UAT 13 step 3 baseline).
    setEnv("FAKE_ENGINE_FIXTURE", fixture("ndjson-lan-real.ndjson"));
    setEnv("FAKE_ENGINE_PAYLOAD", fixture("payload-lan-real.json"));
    ProcessScanBackend backend;
    backend.setEnginePath(QStringLiteral(CYSEC_FAKE_ENGINE_PATH));
    ScanSession s;
    s.setBackend(&backend);
    QSignalSpy hostEvents(&backend, &ScanBackend::eventReceived);
    QSignalSpy reconciled(&s, &ScanSession::reconciled);

    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QTRY_COMPARE_WITH_TIMEOUT(s.state(), ScanSession::Completed, 5000);

    int hosts = 0;
    for (const QList<QVariant> &args : std::as_const(hostEvents)) {
        if (args.at(0).value<ScanEvent>().kind == ScanEventKind::Host)
            ++hosts;
    }
    QCOMPARE(hosts, 19);
    QCOMPARE(reconciled.count(), 1);
    QVERIFY(s.hasPayload());
    QCOMPARE(payloadAssetCount("payload-lan-real.json"), 5);
    QCOMPARE(s.hostsFound(), 5);
    QCOMPARE(s.hosts()->count(), 5);

    QHash<QString, QVariantMap> byIp;
    for (int i = 0; i < s.hosts()->count(); ++i) {
        const QVariantMap h = s.hosts()->hostAt(i);
        byIp.insert(h.value(QStringLiteral("ip")).toString(), h);
    }
    QCOMPARE(byIp.size(), 5);
    QCOMPARE(byIp.value(QStringLiteral("192.0.2.2")).value(QStringLiteral("hostname")).toString(),
             QStringLiteral("host-a.local"));
    QCOMPARE(byIp.value(QStringLiteral("192.0.2.14")).value(QStringLiteral("hostname")).toString(),
             QStringLiteral("host-n.local"));
    const QVariantMap self = byIp.value(QStringLiteral("192.0.2.3"));
    QCOMPARE(self.value(QStringLiteral("hostname")).toString(), QStringLiteral("host-c.local"));
    QCOMPARE(self.value(QStringLiteral("osGuess")).toString(), QStringLiteral("Linux / Unix"));
    QCOMPARE(self.value(QStringLiteral("ports")).toString(), QStringLiteral("22, 7000"));
    QCOMPARE(byIp.value(QStringLiteral("192.0.2.1")).value(QStringLiteral("ports")).toString(),
             QStringLiteral("53, 80, 139 +1"));
    QCOMPARE(byIp.value(QStringLiteral("192.0.2.15")).value(QStringLiteral("ports")).toString(),
             QStringLiteral("23"));
}

void TstSession::integrationCooperativeStop()
{
    setEnv("FAKE_ENGINE_FIXTURE", fixture("ndjson-detailed.ndjson"));
    setEnv("FAKE_ENGINE_CANCEL_PAYLOAD", fixture("payload-cancelled.json"));
    setEnv("FAKE_ENGINE_DELAY_MS", QStringLiteral("200"));
    ProcessScanBackend backend;
    backend.setEnginePath(QStringLiteral(CYSEC_FAKE_ENGINE_PATH));
    ScanSession s;
    s.setBackend(&backend);
    QSignalSpy events(&backend, &ScanBackend::eventReceived);

    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    QTRY_VERIFY_WITH_TIMEOUT(events.count() >= 2, 5000);
    s.stop();
    QCOMPARE(s.state(), ScanSession::Stopping);
    QTRY_COMPARE_WITH_TIMEOUT(s.state(), ScanSession::Partial, 3000);
    QVERIFY(s.hasPayload());
    QVERIFY(s.partial());
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    QCOMPARE(s.exitCode(), 130);
    QCOMPARE(s.hosts()->count(), payloadAssetCount("payload-cancelled.json"));
}

void TstSession::runStubbornToPartial(ScanSession &s, ProcessScanBackend &backend)
{
    setEnv("FAKE_ENGINE_FIXTURE", fixture("ndjson-detailed.ndjson"));
    setEnv("FAKE_ENGINE_CANCEL_PAYLOAD", fixture("payload-cancelled.json"));
    setEnv("FAKE_ENGINE_IGNORE_STDIN", QStringLiteral("1"));
    setEnv("FAKE_ENGINE_HOLD_MS", QStringLiteral("30000"));
    backend.setEnginePath(QStringLiteral(CYSEC_FAKE_ENGINE_PATH));
    backend.setStopGraceMs(300);
    s.setBackend(&backend);

    s.start({QStringLiteral("192.0.2.0/24")}, QString(), false);
    // The fixture streams three hosts before the engine starts holding.
    QTRY_COMPARE_WITH_TIMEOUT(s.hostsFound(), 3, 5000);
    s.stop();
    QCOMPARE(s.state(), ScanSession::Stopping);
    QTRY_COMPARE_WITH_TIMEOUT(s.state(), ScanSession::Partial, 3000);
}

void TstSession::integrationStubbornKill()
{
    ProcessScanBackend backend;
    ScanSession s;
    runStubbornToPartial(s, backend);
    QVERIFY(s.partial());
    QVERIFY(!s.hasPayload());
    QVERIFY(s.payloadPath().isEmpty());
    QVERIFY(s.exitCode() != 0);
    QCOMPARE(s.failure(), ScanSession::NoFailure);
    // The live hosts are the result; they stay for CSV export.
    QCOMPARE(s.hosts()->count(), 3);
    QVERIFY(s.hasUnexportedResults());
    QVERIFY(!backend.isRunning());
}

void TstSession::integrationCsvExportFromLiveHosts()
{
    ProcessScanBackend backend;
    ScanSession s;
    runStubbornToPartial(s, backend);
    QVERIFY(!s.hasPayload());

    Exporter exporter;
    const QString out = m_scratch.filePath(QStringLiteral("out.csv"));
    const QVariantMap result = exporter.exportCsv(s.hosts(), s.partial(), QUrl::fromLocalFile(out));
    QVERIFY2(result.value(QStringLiteral("ok")).toBool(),
             qPrintable(result.value(QStringLiteral("error")).toString()));

    QFile f(out);
    QVERIFY(f.open(QIODevice::ReadOnly));
    const QList<QStringList> rows = parseCsv(QString::fromUtf8(f.readAll()));
    QVERIFY(!rows.isEmpty());
    QCOMPARE(rows.first(),
             (QStringList{QStringLiteral("ip"), QStringLiteral("hostname"), QStringLiteral("mac"),
                          QStringLiteral("mac_vendor"), QStringLiteral("open_ports"),
                          QStringLiteral("os_guess"), QStringLiteral("scan_status")}));

    const QList<HostFact> hosts = s.hosts()->hosts();
    QCOMPARE(rows.size() - 1, hosts.size());
    QStringList csvIps;
    QStringList modelIps;
    for (qsizetype i = 1; i < rows.size(); ++i) {
        QCOMPARE(rows.at(i).size(), 7);
        QCOMPARE(rows.at(i).last(), QStringLiteral("partial"));
        csvIps << rows.at(i).first();
    }
    for (const HostFact &h : hosts)
        modelIps << h.ip;
    QCOMPARE(csvIps, modelIps);

    s.markExported();
    QVERIFY(!s.hasUnexportedResults());

    const QVariantMap none = exporter.exportCsv(nullptr, true, QUrl::fromLocalFile(out));
    QVERIFY(!none.value(QStringLiteral("ok")).toBool());
}

QTEST_MAIN(TstSession)
#include "tst_session.moc"
