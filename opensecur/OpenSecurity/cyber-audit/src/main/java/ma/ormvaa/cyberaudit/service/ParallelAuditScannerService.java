package ma.ormvaa.cyberaudit.service;

import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RiskLevel;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.model.ScanProgressEvent;
import ma.ormvaa.cyberaudit.model.SimulationPreset;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Parallel Virtual-Thread (Project Loom) audit scanner orchestrating all 15 rules
 * with live progress events, simulation presets, and manual auditor overrides.
 */
public class ParallelAuditScannerService {

    private final AuditEvaluatorService evaluatorService;
    private final EndpointTelemetryService telemetryService;
    private final List<Consumer<ScanProgressEvent>> progressListeners = new CopyOnWriteArrayList<>();

    public ParallelAuditScannerService() {
        this(new AuditEvaluatorService(), new EndpointTelemetryService());
    }

    public ParallelAuditScannerService(AuditEvaluatorService evaluatorService, EndpointTelemetryService telemetryService) {
        this.evaluatorService = evaluatorService;
        this.telemetryService = telemetryService;
    }

    public void addProgressListener(Consumer<ScanProgressEvent> listener) {
        if (listener != null) {
            progressListeners.add(listener);
        }
    }

    public void removeProgressListener(Consumer<ScanProgressEvent> listener) {
        progressListeners.remove(listener);
    }

    public AuditReport runLiveScan() {
        long scanStart = System.nanoTime();
        java.util.Locale pinnedLocale = ma.ormvaa.cyberaudit.i18n.I18n.getLocale();
        EndpointProfile endpoint = telemetryService.collectProfile();
        List<AuditRuleDefinition> rules = AuditRuleCatalog.allRules();
        int total = rules.size();
        AtomicInteger completed = new AtomicInteger(0);
        Map<RuleId, AuditRuleEvaluation> evalMap = new EnumMap<>(RuleId.class);

        int maxParallel = (endpoint.platform() == OsPlatform.WINDOWS) ? 4 : 8;
        Semaphore limiter = new Semaphore(maxParallel, true);
        List<Future<AuditRuleEvaluation>> futures = new ArrayList<>(total);

        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            for (AuditRuleDefinition rule : rules) {
                futures.add(executor.submit(() -> ma.ormvaa.cyberaudit.i18n.I18n.withLocale(pinnedLocale, () -> {
                    try {
                        limiter.acquire();
                    } catch (InterruptedException ie) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("Interrupted waiting for scan slot", ie);
                    }
                    AuditRuleEvaluation eval;
                    try {
                        eval = evaluatorService.evaluateRule(rule);
                    } finally {
                        limiter.release();
                    }
                    int done = completed.incrementAndGet();
                    long elapsed = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - scanStart);
                    dispatchProgress(new ScanProgressEvent(
                            done,
                            total,
                            rule.id(),
                            eval.result().statusCode(),
                            elapsed,
                            Thread.currentThread().toString(),
                            false));
                    return eval;
                })));
            }
            for (Future<AuditRuleEvaluation> f : futures) {
                AuditRuleEvaluation eval = f.get();
                evalMap.put(eval.definition().id(), eval);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Virtual Thread execution interrupted: " + e.getMessage(), e);
        } catch (Exception e) {
            throw new IllegalStateException("Virtual Thread execution failed: " + e.getMessage(), e);
        } finally {
            for (Future<AuditRuleEvaluation> f : futures) {
                if (!f.isDone()) {
                    f.cancel(true);
                }
            }
        }

        List<AuditRuleEvaluation> ordered = rules.stream()
                .map(r -> evalMap.get(r.id()))
                .toList();
        long scanDurationMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - scanStart);

        dispatchProgress(new ScanProgressEvent(total, total, null, "DONE", scanDurationMs,
                Thread.currentThread().toString(), true));

        return assembleReport(endpoint, ordered, scanDurationMs, false, "");
    }

    public AuditReport buildSimulatedReport(SimulationPreset preset) {
        EndpointProfile endpoint = telemetryService.collectProfile();
        List<AuditRuleEvaluation> evaluations = new ArrayList<>();
        for (AuditRuleDefinition def : AuditRuleCatalog.allRules()) {
            CheckResult result = switch (preset) {
                case ZERO_TRUST_HARDENED -> new CheckResult.Success(
                        "[SIMULATION] Control verified compliant under Zero-Trust baseline.",
                        "Simulated probe: " + def.id().getCode() + " hardened.");
                case PARTIAL_WORKSTATION -> switch (def.id().ordinal() % 3) {
                    case 0 -> new CheckResult.Success("[SIMULATION] Control compliant.", "Simulated PASS");
                    case 1 -> new CheckResult.Warning("[SIMULATION] Partial hardening requires review.",
                            "Simulated WARN", "Apply CIS/DGSSI hardening snippet.");
                    default -> new CheckResult.Failure("[SIMULATION] Non-compliant baseline.",
                            "Simulated FAIL", "Remediate immediately.");
                };
                case COMPROMISED_ENDPOINT -> switch (def.id().ordinal() % 4) {
                    case 0 -> new CheckResult.Warning("[SIMULATION] Weak configuration.",
                            "Simulated WARN", "Enforce strict policy.");
                    default -> new CheckResult.Failure("[SIMULATION] Critical control bypassed or disabled.",
                            "Simulated FAIL — adversarial exposure detected.",
                            "Isolate host and apply DGSSI emergency remediation.");
                };
            };
            evaluations.add(new AuditRuleEvaluation(def, result, 1L, false, "SIMULATED"));
        }
        return assembleReport(endpoint, evaluations, 15L, true, "Preset: " + preset.name());
    }

    public AuditReport applyManualOverride(AuditReport current, RuleId targetRule, CheckResult overrideResult,
            String reason) {
        List<AuditRuleEvaluation> updated = new ArrayList<>(current.evaluations().size());
        for (AuditRuleEvaluation eval : current.evaluations()) {
            if (eval.definition().id() == targetRule) {
                updated.add(new AuditRuleEvaluation(eval.definition(), overrideResult, eval.durationMs(), true,
                        "MANUAL_OVERRIDE"));
            } else {
                updated.add(eval);
            }
        }
        String simReason = (reason == null || reason.isBlank())
                ? "Manual auditor override on " + targetRule.getCode()
                : "Manual auditor override (" + targetRule.getCode() + "): " + reason.trim();
        return assembleReport(current.endpoint(), updated, current.scanDurationMs(), true, simReason);
    }

    public static AuditReport assembleReport(EndpointProfile endpoint, List<AuditRuleEvaluation> evaluations,
            long scanDurationMs, boolean isSimulated, String simulationReason) {
        int totalWeight = 0;
        double earnedWeight = 0.0;
        int passed = 0;
        int warning = 0;
        int failed = 0;
        int error = 0;

        for (AuditRuleEvaluation eval : evaluations) {
            int w = eval.definition().weight();
            totalWeight += w;
            earnedWeight += eval.result().scoreContribution(w);
            switch (eval.result()) {
                case CheckResult.Success _ -> passed++;
                case CheckResult.Warning _ -> warning++;
                case CheckResult.Failure _ -> failed++;
                case CheckResult.ExecutionError _ -> error++;
            }
        }

        int globalScore = totalWeight == 0 ? 0 : (int) Math.round((earnedWeight / totalWeight) * 100.0);
        globalScore = Math.max(0, Math.min(100, globalScore));
        RiskLevel riskLevel = RiskLevel.fromScore(globalScore);
        String reportId = "ORMVAA-" + UUID.randomUUID().toString().substring(0, 8).toUpperCase();
        Instant now = Instant.now();

        String checksum = AuditReportGeneratorService.computeSha256Checksum(
                reportId, now, endpoint, evaluations, globalScore, riskLevel, isSimulated, simulationReason);
        ReportSealService.SignedSeal seal = ReportSealService.signChecksum(checksum);

        return new AuditReport(
                reportId,
                now,
                endpoint,
                List.copyOf(evaluations),
                globalScore,
                riskLevel,
                scanDurationMs,
                passed,
                warning,
                failed,
                error,
                isSimulated,
                simulationReason == null ? "" : simulationReason,
                checksum,
                seal.signatureHex(),
                seal.publicKeyBase64());
    }

    private void dispatchProgress(ScanProgressEvent event) {
        for (Consumer<ScanProgressEvent> listener : progressListeners) {
            try {
                listener.accept(event);
            } catch (Exception ignored) {
            }
        }
    }
}

