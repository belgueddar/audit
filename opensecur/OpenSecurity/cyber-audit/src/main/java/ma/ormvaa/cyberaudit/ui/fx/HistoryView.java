package ma.ormvaa.cyberaudit.ui.fx;

import com.fasterxml.jackson.databind.JsonNode;
import javafx.application.Platform;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.geometry.Pos;
import javafx.geometry.Side;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableRow;
import javafx.scene.control.TableView;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.RuleId;
import ma.ormvaa.cyberaudit.model.ScanHistoryEntry;
import ma.ormvaa.cyberaudit.service.DecisionAiService;

import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * JavaFX Scan History & Posture Score Delta view: snapshots table, double-click to restore,
 * and multi-format export of any historical snapshot.
 */
public final class HistoryView implements FxView {

    private static final DateTimeFormatter TS_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private final AppState state;
    private final VBox root = new VBox(12);

    private final Label headerTitle = FxKit.label("", "title");
    private final Button aiTrendBtn = new Button();
    private final Button loadSnapshotBtn = new Button();
    private final Button exportHistBtn = new Button("", FxIcons.icon("export", 14));
    private final Button clearHistoryBtn = new Button();

    private final DecisionAiService aiService = new DecisionAiService();
    private final ProgressBar trendBusyBar = new ProgressBar(ProgressBar.INDETERMINATE_PROGRESS);
    private final VBox trendCard = FxKit.card();
    private boolean trendBusy = false;

    private final TableView<ScanHistoryEntry> historyTable = new TableView<>();
    private TableColumn<ScanHistoryEntry, String> colTs;
    private TableColumn<ScanHistoryEntry, String> colId;
    private TableColumn<ScanHistoryEntry, String> colMode;
    private TableColumn<ScanHistoryEntry, String> colScore;
    private TableColumn<ScanHistoryEntry, String> colDelta;
    private TableColumn<ScanHistoryEntry, String> colRisk;
    private TableColumn<ScanHistoryEntry, Number> colDuration;
    private TableColumn<ScanHistoryEntry, String> colCounts;

    public HistoryView(AppState state) {
        this.state = state;
        buildUi();
        refreshI18n();
    }

    private void buildUi() {
        aiTrendBtn.getStyleClass().add("btn-primary");
        aiTrendBtn.setOnAction(_ -> runTrendComparison());

        loadSnapshotBtn.setOnAction(_ -> loadSelected());

        exportHistBtn.setOnAction(_ -> showExportMenu());

        clearHistoryBtn.getStyleClass().add("btn-danger");
        clearHistoryBtn.setOnAction(_ -> {
            state.clearHistory();
            trendCard.setVisible(false);
            trendCard.setManaged(false);
        });

        HBox actions = new HBox(8, aiTrendBtn, loadSnapshotBtn, exportHistBtn, clearHistoryBtn);
        actions.setAlignment(Pos.CENTER_RIGHT);
        HBox top = new HBox(10, headerTitle, FxKit.spacer(), actions);
        top.setAlignment(Pos.CENTER_LEFT);

        trendBusyBar.setMaxWidth(Double.MAX_VALUE);
        trendBusyBar.setVisible(false);
        trendBusyBar.setManaged(false);

        trendCard.getStyleClass().add("stripe-accent");
        trendCard.setVisible(false);
        trendCard.setManaged(false);

        colTs = new TableColumn<>();
        colTs.setCellValueFactory(c -> new SimpleStringProperty(TS_FMT.format(c.getValue().timestamp())));
        colTs.setPrefWidth(155);

        colId = new TableColumn<>();
        colId.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().reportId()));
        colId.setPrefWidth(135);

        colMode = new TableColumn<>();
        colMode.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().simulated() ? I18n.get("history.mode.sim") : I18n.get("history.mode.live")));
        colMode.setPrefWidth(100);

        colScore = new TableColumn<>();
        colScore.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().score() + "/100"));
        colScore.setPrefWidth(90);

        colDelta = new TableColumn<>();
        colDelta.setCellValueFactory(c -> {
            Integer d = c.getValue().deltaFromPrevious();
            String s = d == null ? "—" : (d >= 0 ? "+" + d : String.valueOf(d));
            return new SimpleStringProperty(s);
        });
        colDelta.setPrefWidth(75);

        colRisk = new TableColumn<>();
        colRisk.setCellValueFactory(c -> new SimpleStringProperty(I18n.get(c.getValue().riskLevel().getI18nKey())));
        colRisk.setPrefWidth(115);

        colDuration = new TableColumn<>();
        colDuration.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().durationMs()));
        colDuration.setPrefWidth(95);

        colCounts = new TableColumn<>();
        colCounts.setCellValueFactory(c -> {
            ScanHistoryEntry e = c.getValue();
            return new SimpleStringProperty(
                    e.passedCount() + " / " + e.warningCount() + " / " + e.failedCount() + " / " + e.errorCount());
        });
        colCounts.setPrefWidth(140);

        historyTable.getColumns().add(colTs);
        historyTable.getColumns().add(colId);
        historyTable.getColumns().add(colMode);
        historyTable.getColumns().add(colScore);
        historyTable.getColumns().add(colDelta);
        historyTable.getColumns().add(colRisk);
        historyTable.getColumns().add(colDuration);
        historyTable.getColumns().add(colCounts);
        historyTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);
        historyTable.setItems(state.history);

        historyTable.setRowFactory(_ -> {
            TableRow<ScanHistoryEntry> row = new TableRow<>();
            row.setOnMouseClicked(e -> {
                if (e.getClickCount() == 2 && !row.isEmpty()) {
                    state.loadSnapshot(row.getItem());
                }
            });
            return row;
        });

        historyTable.setOnKeyPressed(e -> {
            int count = historyTable.getItems().size();
            if (count == 0) {
                return;
            }
            if (e.getCode() == KeyCode.J) {
                int next = Math.min(count - 1, historyTable.getSelectionModel().getSelectedIndex() + 1);
                historyTable.getSelectionModel().select(next);
                historyTable.scrollTo(next);
                e.consume();
            } else if (e.getCode() == KeyCode.K) {
                int prev = Math.max(0, historyTable.getSelectionModel().getSelectedIndex() - 1);
                historyTable.getSelectionModel().select(prev);
                historyTable.scrollTo(prev);
                e.consume();
            } else if (e.getCode() == KeyCode.ENTER) {
                loadSelected();
                e.consume();
            }
        });

        VBox.setVgrow(historyTable, Priority.ALWAYS);
        root.getChildren().addAll(top, trendBusyBar, trendCard, historyTable);
    }

    private void loadSelected() {
        ScanHistoryEntry sel = historyTable.getSelectionModel().getSelectedItem();
        if (sel != null) {
            state.loadSnapshot(sel);
        }
    }

    private void showExportMenu() {
        ScanHistoryEntry sel = historyTable.getSelectionModel().getSelectedItem();
        AuditReport snap = sel != null ? sel.snapshot() : null;
        if (snap == null) {
            state.info(I18n.get("dialog.no_scan"));
            return;
        }
        ContextMenu menu = new ContextMenu();
        MenuItem html = new MenuItem(I18n.get("btn.export_html"));
        html.setOnAction(_ -> state.exportReport(snap, "html"));
        MenuItem json = new MenuItem(I18n.get("btn.export_json"));
        json.setOnAction(_ -> state.exportReport(snap, "json"));
        MenuItem sarif = new MenuItem(I18n.get("btn.export_sarif"));
        sarif.setOnAction(_ -> state.exportReport(snap, "sarif"));
        menu.getItems().addAll(html, json, sarif);
        menu.show(exportHistBtn, Side.BOTTOM, 0, 4);
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        headerTitle.setText(I18n.get("tab.history"));
        aiTrendBtn.setText(trendBusy ? I18n.get("ai.trend.analyzing") : I18n.get("ai.trend.btn"));
        loadSnapshotBtn.setText(I18n.get("btn.load_snapshot"));
        exportHistBtn.setText(I18n.get("btn.export_menu"));
        clearHistoryBtn.setText(I18n.get("btn.clear_history"));

        colTs.setText(I18n.get("history.col.time"));
        colId.setText(I18n.get("history.col.id"));
        colMode.setText(I18n.get("history.col.mode"));
        colScore.setText(I18n.get("history.col.score"));
        colDelta.setText(I18n.get("history.col.delta"));
        colRisk.setText(I18n.get("history.col.risk"));
        colDuration.setText(I18n.get("history.col.duration"));
        colCounts.setText(I18n.get("history.col.counts"));

        historyTable.refresh();
    }

    private void runTrendComparison() {
        if (trendBusy) {
            return;
        }
        if (state.history.size() < 2) {
            state.toast(I18n.get("ai.trend.need_two"));
            return;
        }
        ScanHistoryEntry newest = state.history.getFirst();
        ScanHistoryEntry sel = historyTable.getSelectionModel().getSelectedItem();
        ScanHistoryEntry baseline = (sel != null && sel != newest) ? sel : state.history.get(1);

        trendBusy = true;
        aiTrendBtn.setDisable(true);
        aiTrendBtn.setText(I18n.get("ai.trend.analyzing"));
        trendBusyBar.setVisible(true);
        trendBusyBar.setManaged(true);

        Thread.ofVirtual().name("ai-trend-compare").start(() -> {
            DecisionAiService.Outcome out = aiService.compareScans(baseline.snapshot(), newest.snapshot());
            Platform.runLater(() -> {
                trendBusy = false;
                aiTrendBtn.setDisable(false);
                aiTrendBtn.setText(I18n.get("ai.trend.btn"));
                trendBusyBar.setVisible(false);
                trendBusyBar.setManaged(false);
                trendCard.getChildren().clear();
                if (out.ok()) {
                    renderTrendCard(baseline, newest, out.payload());
                } else {
                    trendCard.getChildren().add(FxKit.wrapped(out.error(), "text-fail"));
                }
                trendCard.setVisible(true);
                trendCard.setManaged(true);
            });
        });
    }

    private void renderTrendCard(ScanHistoryEntry base, ScanHistoryEntry curr, JsonNode p) {
        int delta = curr.score() - base.score();
        String deltaLabel = (delta >= 0 ? "+" : "") + delta + " pts";
        HBox hdr = new HBox(8,
                FxKit.label(I18n.get("ai.trend.title"), "h2"),
                FxKit.chip(base.reportId() + " (" + base.score() + ") → " + curr.reportId() + " (" + curr.score() + ")", "neutral"),
                FxKit.chip(deltaLabel, delta >= 0 ? "pass" : "fail"));
        hdr.setAlignment(Pos.CENTER_LEFT);
        trendCard.getChildren().add(hdr);
        trendCard.getChildren().add(FxKit.wrapped(p.path("trendSummary").asText()));

        JsonNode regs = p.path("regressions");
        if (regs.isArray() && !regs.isEmpty()) {
            trendCard.getChildren().add(FxKit.label("✕ " + I18n.get("ai.trend.regressions"), "h2", "text-fail"));
            for (JsonNode r : regs) {
                trendCard.getChildren().add(ruleJumpRow(r.path("ruleId").asText(), r.path("detail").asText(), "fail"));
            }
        }
        JsonNode imps = p.path("improvements");
        if (imps.isArray() && !imps.isEmpty()) {
            trendCard.getChildren().add(FxKit.label("✓ " + I18n.get("ai.trend.improvements"), "h2", "text-pass"));
            for (JsonNode im : imps) {
                trendCard.getChildren().add(ruleJumpRow(im.path("ruleId").asText(), im.path("detail").asText(), "pass"));
            }
        }
        String focus = p.path("nextFocus").asText("");
        if (!focus.isBlank()) {
            trendCard.getChildren().add(FxKit.wrapped(I18n.get("ai.trend.next_focus") + " " + focus, "text-accent"));
        }
    }

    private HBox ruleJumpRow(String code, String detail, String variant) {
        Button chip = new Button(code);
        chip.getStyleClass().addAll("chip", "chip-" + variant);
        for (RuleId rid : RuleId.values()) {
            if (rid.getCode().equalsIgnoreCase(code)) {
                chip.setOnAction(_ -> state.jumpToRule.accept(rid));
                break;
            }
        }
        Label txt = FxKit.wrapped(detail, "muted");
        HBox.setHgrow(txt, Priority.ALWAYS);
        HBox row = new HBox(8, chip, txt);
        row.setAlignment(Pos.CENTER_LEFT);
        return row;
    }
}
