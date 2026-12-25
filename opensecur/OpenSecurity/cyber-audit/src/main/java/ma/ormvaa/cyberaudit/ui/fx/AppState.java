package ma.ormvaa.cyberaudit.ui.fx;

import javafx.application.Platform;
import javafx.beans.property.BooleanProperty;
import javafx.beans.property.IntegerProperty;
import javafx.beans.property.ObjectProperty;
import javafx.beans.property.SimpleBooleanProperty;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.beans.property.StringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.scene.control.Alert;
import javafx.scene.control.ButtonType;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.OsPlatform;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.model.ScanHistoryEntry;
import ma.ormvaa.cyberaudit.model.ScanProgressEvent;
import ma.ormvaa.cyberaudit.model.SimulationPreset;
import ma.ormvaa.cyberaudit.probe.LinuxUserContext;
import ma.ormvaa.cyberaudit.service.AuditReportGeneratorService;
import ma.ormvaa.cyberaudit.service.AuditRuleCatalog;
import ma.ormvaa.cyberaudit.service.CommandExecutionService;
import ma.ormvaa.cyberaudit.service.EndpointTelemetryService;
import ma.ormvaa.cyberaudit.service.ManualOverridePolicy;
import ma.ormvaa.cyberaudit.service.ParallelAuditScannerService;
import ma.ormvaa.cyberaudit.service.ScanHistoryStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.awt.Desktop;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/**
 * Shared, UI-toolkit-independent-ish application state for all JavaFX views:
 * services, current report, history, scan lifecycle, export. All property mutations happen on the FX thread.
 */
public final class AppState {

    private static final Logger LOG = LoggerFactory.getLogger(AppState.class);
    public static final int MAX_HISTORY_ENTRIES = 50;

    public enum PresetChoice { LIVE, HARDENED, PARTIAL, COMPROMISED }

    // ---- Services ----
    public final ParallelAuditScannerService scannerService;
    public final EndpointTelemetryService telemetryService;
    public final AuditReportGeneratorService reportGenerator;
    public final CommandExecutionService commandService;

    // ---- Observable state (FX thread) ----
    public final ObjectProperty<AuditReport> currentReport = new SimpleObjectProperty<>();
    public final ObjectProperty<EndpointProfile> endpoint = new SimpleObjectProperty<>();
    public final ObservableList<ScanHistoryEntry> history = FXCollections.observableArrayList();
    public final BooleanProperty scanInProgress = new SimpleBooleanProperty(false);
    public final IntegerProperty scanCompleted = new SimpleIntegerProperty(0);
    public final IntegerProperty scanTotal = new SimpleIntegerProperty(AuditRuleCatalog.allRules().size());
    public final StringProperty progressCaption = new SimpleStringProperty("");
    public final ObjectProperty<PresetChoice> preset = new SimpleObjectProperty<>(PresetChoice.LIVE);

    // ---- Hooks wired by the shell / views ----
    private Consumer<String> navigator = _ -> { };
    private Consumer<String> toaster = _ -> { };
    private Window owner;
    /** Set by PostureView: select and reveal a rule row. */
    public Consumer<RuleId> jumpToRule = _ -> { };
    /** Set by CommandHubView: select a command by catalog id. */
    public Consumer<String> selectCommand = _ -> { };

    private final Consumer<ScanProgressEvent> progressListener = this::onScanProgress;

    public AppState(ParallelAuditScannerService scannerService, EndpointTelemetryService telemetryService,
                    AuditReportGeneratorService reportGenerator, CommandExecutionService commandService) {
        this.scannerService = scannerService;
        this.telemetryService = telemetryService;
        this.reportGenerator = reportGenerator;
        this.commandService = commandService;
        scannerService.addProgressListener(progressListener);
        history.addAll(ScanHistoryStore.load());
    }

    public void bindShell(Window owner, Consumer<String> navigator, Consumer<String> toaster) {
        this.owner = owner;
        this.navigator = navigator;
        this.toaster = toaster;
    }

    public Window owner() {
        return owner;
    }

    public void navigate(String viewId) {
        navigator.accept(viewId);
    }

    public void toast(String message) {
        toaster.accept(message);
    }

    public void shutdown() {
        scannerService.removeProgressListener(progressListener);
        commandService.close();
        ma.ormvaa.cyberaudit.service.DecisionAiService.shutdownPersistentHost();
    }

    // ---------------------------------------------------------------- telemetry

    public void loadInitialEndpointProfileAsync() {
        Thread.ofVirtual().name("init-telemetry").start(() -> {
            EndpointProfile profile = telemetryService.collectProfile();
            Platform.runLater(() -> endpoint.set(profile));
        });
    }

    // ---------------------------------------------------------------- scanning

    public void runSelectedScan() {
        if (scanInProgress.get()) {
            return;
        }
        PresetChoice choice = preset.get() == null ? PresetChoice.LIVE : preset.get();
        navigate("POSTURE");
        scanInProgress.set(true);
        scanCompleted.set(0);

        Thread.ofVirtual().name("audit-scan-runner").start(() -> {
            try {
                AuditReport report = switch (choice) {
                    case LIVE -> scannerService.runLiveScan();
                    case HARDENED -> scannerService.buildSimulatedReport(SimulationPreset.ZERO_TRUST_HARDENED);
                    case PARTIAL -> scannerService.buildSimulatedReport(SimulationPreset.PARTIAL_WORKSTATION);
                    case COMPROMISED -> scannerService.buildSimulatedReport(SimulationPreset.COMPROMISED_ENDPOINT);
                };
                Platform.runLater(() -> {
                    recordReport(report);
                    scanCompleted.set(AuditRuleCatalog.allRules().size());
                    progressCaption.set(I18n.get("label.progress.done",
                            report.evaluations().size(), report.evaluations().size(), report.scanDurationMs()));
                    toast(I18n.get("toast.scan_done", report.globalScore()));
                });
            } catch (Exception ex) {
                LOG.error("Audit scan failed: {}", ex.getMessage(), ex);
                Platform.runLater(() -> error("Audit Error", String.valueOf(ex.getMessage())));
            } finally {
                Platform.runLater(() -> scanInProgress.set(false));
            }
        });
    }

    private void onScanProgress(ScanProgressEvent evt) {
        Platform.runLater(() -> {
            scanCompleted.set(evt.completedRules());
            if (!evt.finished()) {
                String code = evt.currentRule() != null ? evt.currentRule().getCode() : "";
                progressCaption.set(I18n.get("label.progress.running",
                        evt.completedRules(), evt.totalRules(), evt.elapsedMs(), code));
            }
        });
    }

    public void applyManualOverride(RuleId ruleId, CheckResult newResult, String reason) {
        AuditReport current = currentReport.get();
        if (current == null) {
            return;
        }
        if (!ManualOverridePolicy.isAcceptableReason(reason)) {
            toast(I18n.get("toast.override_reason_required"));
            return;
        }
        AuditReport updated = scannerService.applyManualOverride(current, ruleId, newResult, reason);
        recordReport(updated);
        toast(I18n.get("toast.override_applied", ruleId.getCode()));
    }

    /** Adds the report to history (newest first) and makes it current. */
    public void recordReport(AuditReport report) {
        Integer delta = history.isEmpty() ? null : (report.globalScore() - history.getFirst().score());
        history.addFirst(new ScanHistoryEntry(
                report.reportId(), report.generatedAt(), report.isSimulated(),
                report.globalScore(), delta, report.riskLevel(), report.scanDurationMs(),
                report.passedCount(), report.warningCount(), report.failedCount(), report.errorCount(), report));
        while (history.size() > MAX_HISTORY_ENTRIES) {
            history.removeLast();
        }
        ScanHistoryStore.save(List.copyOf(history));
        showReport(report);
    }

    public void clearHistory() {
        history.clear();
        ScanHistoryStore.clear();
    }

    /** Makes a report current without touching history (used when loading a snapshot). */
    public void showReport(AuditReport report) {
        endpoint.set(report.endpoint());
        currentReport.set(report);
    }

    public void loadSnapshot(ScanHistoryEntry entry) {
        showReport(entry.snapshot());
        navigate("POSTURE");
        toast(I18n.get("toast.snapshot_loaded", entry.reportId()));
    }

    // ---------------------------------------------------------------- dialogs

    public void info(String message) {
        Alert a = new Alert(Alert.AlertType.INFORMATION, message, ButtonType.OK);
        a.initOwner(owner);
        a.setHeaderText(null);
        a.showAndWait();
    }

    public void error(String title, String message) {
        Alert a = new Alert(Alert.AlertType.ERROR, message, ButtonType.OK);
        a.initOwner(owner);
        a.setTitle(title);
        a.setHeaderText(null);
        a.showAndWait();
    }

    public boolean confirm(String title, String message) {
        Alert a = new Alert(Alert.AlertType.CONFIRMATION, message, ButtonType.YES, ButtonType.NO);
        a.initOwner(owner);
        a.setTitle(title);
        a.setHeaderText(null);
        return a.showAndWait().orElse(ButtonType.NO) == ButtonType.YES;
    }

    // ---------------------------------------------------------------- export

    public void exportReport(AuditReport report, String ext) {
        if (report == null) {
            info(I18n.get("dialog.no_scan"));
            return;
        }
        FileChooser chooser = new FileChooser();
        chooser.setInitialFileName(report.reportId() + "." + ext);
        chooser.getExtensionFilters().add(
                new FileChooser.ExtensionFilter(ext.toUpperCase(Locale.ROOT) + " Report", "*." + ext));
        java.io.File chosen = chooser.showSaveDialog(owner);
        if (chosen == null) {
            return;
        }
        Path target = chosen.toPath();
        if (!target.getFileName().toString().toLowerCase(Locale.ROOT).endsWith("." + ext)) {
            target = target.resolveSibling(target.getFileName() + "." + ext);
        }
        final Path finalTarget = target;
        Thread.ofVirtual().name("export-report-" + ext).start(() -> {
            try {
                String content = switch (ext) {
                    case "html" -> reportGenerator.generateHtmlReport(report);
                    case "sarif" -> reportGenerator.generateSarifReport(report);
                    default -> reportGenerator.generateJsonReport(report);
                };
                String exportOwner = resolveLinuxSudoSession()
                        .map(LinuxUserContext.DesktopSession::username)
                        .orElse(null);
                AuditReportGeneratorService.writeSecureReport(finalTarget, content, exportOwner);
                Platform.runLater(() -> {
                    toast(I18n.get("toast.exported", ext.toUpperCase(Locale.ROOT)));
                    Alert a = new Alert(Alert.AlertType.CONFIRMATION,
                            I18n.get("dialog.export.success", finalTarget.toAbsolutePath()),
                            ButtonType.YES, ButtonType.NO);
                    a.initOwner(owner);
                    a.setTitle(I18n.get("dialog.export.title"));
                    a.setHeaderText(null);
                    if (a.showAndWait().orElse(ButtonType.NO) == ButtonType.YES) {
                        openFileCrossPlatform(finalTarget);
                    }
                });
            } catch (IOException ex) {
                Platform.runLater(() -> error(I18n.get("dialog.export.title"), "Export error: " + ex.getMessage()));
            }
        });
    }

    /**
     * Cross-platform file/browser opener with privilege-dropped xdg-open on Linux under sudo
     * (effective UID 0 via /proc/self/status, forwarding X11/Wayland vars) and a clipboard fallback.
     */
    private void openFileCrossPlatform(Path file) {
        Thread.ofVirtual().name("open-report").start(() -> {
            boolean opened = false;
            boolean linuxRoot = OsPlatform.current() == OsPlatform.LINUX && isLinuxEffectiveRoot();
            if (linuxRoot) {
                opened = openFileDroppedFromLinuxRoot(file);
            } else {
                try {
                    if (Desktop.isDesktopSupported()) {
                        Desktop d = Desktop.getDesktop();
                        String lower = file.getFileName().toString().toLowerCase(Locale.ROOT);
                        boolean isHtml = lower.endsWith(".html") || lower.endsWith(".htm");
                        if (isHtml && d.isSupported(Desktop.Action.BROWSE)) {
                            d.browse(file.toUri());
                            opened = true;
                        } else if (d.isSupported(Desktop.Action.OPEN)) {
                            d.open(file.toFile());
                            opened = true;
                        } else if (d.isSupported(Desktop.Action.BROWSE)) {
                            d.browse(file.toUri());
                            opened = true;
                        }
                    }
                } catch (Exception e) {
                    LOG.debug("Desktop open unavailable: {}", e.getMessage());
                }
                if (!opened && OsPlatform.current() == OsPlatform.LINUX) {
                    try {
                        Process p = new ProcessBuilder("xdg-open", file.toAbsolutePath().normalize().toString())
                                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                                .redirectError(ProcessBuilder.Redirect.DISCARD)
                                .start();
                        p.waitFor(2, TimeUnit.SECONDS);
                        opened = !p.isAlive() ? p.exitValue() == 0 : true;
                    } catch (Exception e) {
                        LOG.debug("xdg-open fallback failed: {}", e.getMessage());
                    }
                }
            }
            if (!opened) {
                Platform.runLater(() -> {
                    Alert a = new Alert(Alert.AlertType.CONFIRMATION,
                            I18n.get("dialog.open.fallback", file.toAbsolutePath()), ButtonType.YES, ButtonType.NO);
                    a.initOwner(owner);
                    a.setTitle(I18n.get("dialog.export.title"));
                    a.setHeaderText(null);
                    if (a.showAndWait().orElse(ButtonType.NO) == ButtonType.YES) {
                        FxKit.copyToClipboard(file.toAbsolutePath().toString());
                    }
                });
            }
        });
    }

    private static boolean isLinuxEffectiveRoot() {
        try {
            Path status = Path.of("/proc/self/status");
            if (Files.isReadable(status)) {
                for (String line : Files.readAllLines(status, StandardCharsets.UTF_8)) {
                    if (line.startsWith("Uid:")) {
                        String[] parts = line.substring(4).trim().split("\\s+");
                        return parts.length >= 2 && "0".equals(parts[1]);
                    }
                }
            }
        } catch (IOException | SecurityException ignored) {
            // treat as non-root
        }
        return false;
    }

    private static Optional<LinuxUserContext.DesktopSession> resolveLinuxSudoSession() {
        if (OsPlatform.current() != OsPlatform.LINUX || !isLinuxEffectiveRoot()) {
            return Optional.empty();
        }
        try {
            return LinuxUserContext.resolveElevatedDesktopSession(
                    new ma.ormvaa.cyberaudit.probe.DefaultOsProbeExecutor());
        } catch (Exception e) {
            LOG.debug("Unable to resolve elevated desktop session: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private static boolean openFileDroppedFromLinuxRoot(Path file) {
        Optional<LinuxUserContext.DesktopSession> session = resolveLinuxSudoSession();
        if (session.isEmpty()) {
            LOG.info("Refusing to launch browser/xdg-open as root without a valid non-root SUDO_USER.");
            return false;
        }
        try {
            List<String> cmd = new ArrayList<>(LinuxUserContext.wrapForDesktopSession(
                    List.of("xdg-open", file.toAbsolutePath().normalize().toString()), session.get()));
            int insertIdx = cmd.indexOf("env");
            if (insertIdx >= 0) {
                int pos = insertIdx + 1;
                for (String var : List.of("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")) {
                    String val = System.getenv(var);
                    if (val != null && !val.isBlank()) {
                        cmd.add(pos++, var + "=" + val);
                    }
                }
            }
            Process p = new ProcessBuilder(cmd)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            p.waitFor(2, TimeUnit.SECONDS);
            return !p.isAlive() ? p.exitValue() == 0 : true;
        } catch (Exception e) {
            LOG.debug("Dropped-privilege xdg-open failed: {}", e.getMessage());
            return false;
        }
    }
}
