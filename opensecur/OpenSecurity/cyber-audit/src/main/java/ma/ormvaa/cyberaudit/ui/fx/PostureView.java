package ma.ormvaa.cyberaudit.ui.fx;

import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleObjectProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.ComboBox;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Label;
import javafx.scene.control.MenuItem;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.SplitPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.control.ToggleGroup;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.AuditReport;
import ma.ormvaa.cyberaudit.model.AuditRuleDefinition;
import ma.ormvaa.cyberaudit.model.AuditRuleEvaluation;
import ma.ormvaa.cyberaudit.model.CheckResult;
import ma.ormvaa.cyberaudit.model.RuleCategory;
import ma.ormvaa.cyberaudit.model.RuleId;

import java.util.EnumMap;
import java.util.Locale;
import java.util.Map;

/**
 * Primary JavaFX workspace: Compliance Ring Gauge, 6 interactive CIS/DGSSI domain cards,
 * filter strip, 15-rule sortable matrix, and rule detail inspector pane.
 */
public final class PostureView implements FxView {

    private enum StatusFilter { ALL, PASS, WARN, FAIL_OR_ERROR }

    private record PresetItem(AppState.PresetChoice choice, String label) {
        @Override public String toString() { return label; }
    }

    private final AppState state;
    private final VBox root = new VBox(12);

    // Header
    private final Label headerTitle = FxKit.label("", "title");
    private final ComboBox<PresetItem> presetCombo = new ComboBox<>();
    private final Button scanButton = FxKit.primaryButton("", FxIcons.icon("play", 13));
    private final Button exportButton = new Button("", FxIcons.icon("export", 14));
    private final ProgressBar scanProgressBar = new ProgressBar(0);

    // Hero row
    private final ComplianceRingGaugeFx ringGauge = new ComplianceRingGaugeFx();
    private final Label passCountLbl = FxKit.label("—", "mono", "text-pass");
    private final Label warnCountLbl = FxKit.label("—", "mono", "text-warn");
    private final Label failCountLbl = FxKit.label("—", "mono", "text-fail");
    private final Label durationLbl = FxKit.label("", "muted");

    private final Map<RuleCategory, VBox> domainCards = new EnumMap<>(RuleCategory.class);
    private final Map<RuleCategory, Label> domainTitles = new EnumMap<>(RuleCategory.class);
    private final Map<RuleCategory, Label> domainValues = new EnumMap<>(RuleCategory.class);
    private final Map<RuleCategory, ProgressBar> domainBars = new EnumMap<>(RuleCategory.class);

    // Filters
    private final TextField searchField = new TextField();
    private final ToggleButton segAllBtn = new ToggleButton("All");
    private final ToggleButton segPassBtn = new ToggleButton("PASS");
    private final ToggleButton segWarnBtn = new ToggleButton("WARN");
    private final ToggleButton segFailBtn = new ToggleButton("FAIL / ERR");
    private final Button activeCatChip = new Button();
    private final Label progressCaption = FxKit.label("", "muted");

    // Empty vs Results area
    private final StackPane matrixArea = new StackPane();
    private final VBox emptyCard = new VBox(14);
    private final Label emptyTitleLbl = FxKit.label("", "title");
    private final Label emptySubLbl = FxKit.wrapped("", "muted");
    private final Button emptyCtaBtn = FxKit.primaryButton("", FxIcons.icon("play", 14));

    private final SplitPane resultsSplit = new SplitPane();
    private final ObservableList<AuditRuleEvaluation> baseEvaluations = FXCollections.observableArrayList();
    private final FilteredList<AuditRuleEvaluation> filteredEvaluations = new FilteredList<>(baseEvaluations, _ -> true);
    private final TableView<AuditRuleEvaluation> auditTable = new TableView<>();
    private final RuleDetailPaneFx detailPane;

    private TableColumn<AuditRuleEvaluation, String> colId;
    private TableColumn<AuditRuleEvaluation, String> colRule;
    private TableColumn<AuditRuleEvaluation, String> colCategory;
    private TableColumn<AuditRuleEvaluation, String> colStandards;
    private TableColumn<AuditRuleEvaluation, Number> colWeight;
    private TableColumn<AuditRuleEvaluation, CheckResult> colStatus;
    private TableColumn<AuditRuleEvaluation, Number> colDuration;

    private RuleCategory selectedCategoryFilter = null;
    private StatusFilter statusFilter = StatusFilter.ALL;
    private boolean updatingPresets = false;

    public PostureView(AppState state) {
        this.state = state;
        this.detailPane = new RuleDetailPaneFx(state, state::applyManualOverride);

        buildUi();
        wireState();
        refreshI18n();
    }

    private void buildUi() {
        // 1. Header bar
        presetCombo.setOnAction(_ -> {
            if (!updatingPresets && presetCombo.getValue() != null) {
                state.preset.set(presetCombo.getValue().choice());
            }
        });
        scanButton.setOnAction(_ -> state.runSelectedScan());
        exportButton.setOnAction(_ -> showExportMenu());

        HBox headerActions = new HBox(8, presetCombo, scanButton, exportButton);
        headerActions.setAlignment(Pos.CENTER_RIGHT);
        HBox headerBar = new HBox(10, headerTitle, FxKit.spacer(), headerActions);
        headerBar.setAlignment(Pos.CENTER_LEFT);

        // 2. Thin progress bar
        scanProgressBar.setMaxWidth(Double.MAX_VALUE);

        // 3. Hero row: Score card + 3x2 domain grid
        passCountLbl.setStyle("-fx-font-weight: bold;");
        warnCountLbl.setStyle("-fx-font-weight: bold;");
        failCountLbl.setStyle("-fx-font-weight: bold;");
        VBox metrics = new VBox(6, passCountLbl, warnCountLbl, failCountLbl, durationLbl);
        metrics.setAlignment(Pos.CENTER_LEFT);
        HBox scoreRow = new HBox(14, ringGauge, metrics);
        scoreRow.setAlignment(Pos.CENTER_LEFT);
        VBox scoreCard = FxKit.card(scoreRow);
        scoreCard.getStyleClass().add("score-card");
        scoreCard.setMinWidth(292);
        scoreCard.setPrefWidth(304);

        GridPane domainGrid = new GridPane();
        domainGrid.setHgap(10);
        domainGrid.setVgap(10);
        HBox.setHgrow(domainGrid, Priority.ALWAYS);
        for (int c = 0; c < 3; c++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / 3.0);
            cc.setHgrow(Priority.ALWAYS);
            domainGrid.getColumnConstraints().add(cc);
        }

        RuleCategory[] cats = RuleCategory.values();
        for (int i = 0; i < cats.length; i++) {
            RuleCategory cat = cats[i];
            Label t = FxKit.label("", "subtitle");
            t.setStyle("-fx-font-weight: bold;");
            Label v = FxKit.label("—", "mono", "h2");
            ProgressBar bar = new ProgressBar(0);
            bar.setMaxWidth(Double.MAX_VALUE);
            VBox card = new VBox(6, t, v, bar);
            card.getStyleClass().addAll("card", "interactive");
            card.setOnMouseClicked(_ -> {
                selectedCategoryFilter = (selectedCategoryFilter == cat) ? null : cat;
                updateDomainCardStates();
                applyFilter();
            });
            domainCards.put(cat, card);
            domainTitles.put(cat, t);
            domainValues.put(cat, v);
            domainBars.put(cat, bar);
            domainGrid.add(card, i % 3, i / 3);
        }

        HBox heroRow = new HBox(12, scoreCard, domainGrid);
        heroRow.setFillHeight(true);

        // 4. Filter strip
        searchField.setPrefWidth(210);
        searchField.setPromptText("Ctrl+K · R01..R15");
        searchField.textProperty().addListener((_, _, _) -> applyFilter());

        ToggleGroup segGroup = new ToggleGroup();
        configureSegment(segAllBtn, segGroup, StatusFilter.ALL);
        configureSegment(segPassBtn, segGroup, StatusFilter.PASS);
        configureSegment(segWarnBtn, segGroup, StatusFilter.WARN);
        configureSegment(segFailBtn, segGroup, StatusFilter.FAIL_OR_ERROR);
        segAllBtn.setSelected(true);
        HBox segmented = new HBox(2, segAllBtn, segPassBtn, segWarnBtn, segFailBtn);
        segmented.getStyleClass().add("segmented");
        segmented.setAlignment(Pos.CENTER_LEFT);

        activeCatChip.getStyleClass().addAll("chip", "chip-accent");
        activeCatChip.setVisible(false);
        activeCatChip.setManaged(false);
        activeCatChip.setOnAction(_ -> {
            selectedCategoryFilter = null;
            updateDomainCardStates();
            applyFilter();
        });

        HBox filterLeft = new HBox(8, searchField, segmented, activeCatChip);
        filterLeft.setAlignment(Pos.CENTER_LEFT);
        HBox filterStrip = new HBox(10, filterLeft, FxKit.spacer(), progressCaption);
        filterStrip.setAlignment(Pos.CENTER_LEFT);

        // 5. Empty onboarding card & Results SplitPane
        buildEmptyState();
        buildMatrixAndInspector();

        matrixArea.getChildren().addAll(emptyCard, resultsSplit);
        resultsSplit.setVisible(false);
        resultsSplit.setManaged(false);
        VBox.setVgrow(matrixArea, Priority.ALWAYS);

        root.getChildren().addAll(headerBar, scanProgressBar, heroRow, filterStrip, matrixArea);
    }

    private void configureSegment(ToggleButton btn, ToggleGroup group, StatusFilter choice) {
        btn.setToggleGroup(group);
        btn.setOnAction(_ -> {
            if (!btn.isSelected()) {
                btn.setSelected(true);
            }
            statusFilter = choice;
            applyFilter();
        });
    }

    private void buildEmptyState() {
        emptyCard.getStyleClass().addAll("card", "empty-hero");
        emptyCard.setAlignment(Pos.CENTER);
        emptySubLbl.setAlignment(Pos.CENTER);
        emptySubLbl.setMaxWidth(520);
        emptyCtaBtn.setOnAction(_ -> state.runSelectedScan());
        StackPane emptyMark = new StackPane(FxIcons.icon("shield", 36, "graphic-stroke"));
        emptyMark.getStyleClass().add("brand-mark");
        emptyMark.setMinSize(64, 64);
        emptyMark.setPrefSize(64, 64);
        emptyMark.setMaxSize(64, 64);
        emptyCard.getChildren().addAll(
                emptyMark,
                emptyTitleLbl,
                emptySubLbl,
                emptyCtaBtn);
    }

    private void buildMatrixAndInspector() {
        colId = new TableColumn<>();
        colId.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().definition().id().getCode()));
        colId.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setGraphic(null);
                } else {
                    setText(item);
                    getStyleClass().remove("rule-id");
                    getStyleClass().add("rule-id");
                }
            }
        });
        colId.setPrefWidth(64);
        colId.setMaxWidth(78);

        colRule = new TableColumn<>();
        colRule.setCellValueFactory(c -> new SimpleStringProperty(I18n.get(c.getValue().definition().titleKey())));
        colRule.setPrefWidth(215);

        colCategory = new TableColumn<>();
        colCategory.setCellValueFactory(c -> new SimpleStringProperty(
                I18n.get(c.getValue().definition().category().getI18nKey())));
        colCategory.setPrefWidth(145);

        colStandards = new TableColumn<>();
        colStandards.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().definition().cisControlRef()));
        colStandards.setPrefWidth(95);

        colWeight = new TableColumn<>();
        colWeight.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().definition().weight()));
        colWeight.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.intValue() + "%");
            }
        });
        colWeight.setPrefWidth(68);
        colWeight.setMaxWidth(84);

        colStatus = new TableColumn<>();
        colStatus.setCellValueFactory(c -> new SimpleObjectProperty<>(c.getValue().result()));
        colStatus.setComparator((a, b) -> Integer.compare(statusRank(a), statusRank(b)));
        colStatus.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(CheckResult item, boolean empty) {
                super.updateItem(item, empty);
                setText(null);
                setGraphic(empty || item == null ? null : FxKit.statusChip(item));
            }
        });
        colStatus.setPrefWidth(104);
        colStatus.setMaxWidth(120);

        colDuration = new TableColumn<>();
        colDuration.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().durationMs()));
        colDuration.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(Number item, boolean empty) {
                super.updateItem(item, empty);
                setText(empty || item == null ? null : item.longValue() + " ms");
            }
        });
        colDuration.setPrefWidth(82);
        colDuration.setMaxWidth(98);

        auditTable.getColumns().add(colId);
        auditTable.getColumns().add(colRule);
        auditTable.getColumns().add(colCategory);
        auditTable.getColumns().add(colStandards);
        auditTable.getColumns().add(colWeight);
        auditTable.getColumns().add(colStatus);
        auditTable.getColumns().add(colDuration);
        auditTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        SortedList<AuditRuleEvaluation> sorted = new SortedList<>(filteredEvaluations);
        sorted.comparatorProperty().bind(auditTable.comparatorProperty());
        auditTable.setItems(sorted);

        auditTable.getSelectionModel().selectedItemProperty().addListener((_, _, sel) -> {
            AuditReport rep = state.currentReport.get();
            boolean elevated = rep != null && rep.endpoint().elevated();
            detailPane.showEvaluation(sel, elevated);
        });

        auditTable.setOnKeyPressed(e -> {
            int count = auditTable.getItems().size();
            if (count == 0) {
                return;
            }
            if (e.getCode() == KeyCode.J) {
                int next = Math.min(count - 1, auditTable.getSelectionModel().getSelectedIndex() + 1);
                auditTable.getSelectionModel().select(next);
                auditTable.scrollTo(next);
                e.consume();
            } else if (e.getCode() == KeyCode.K) {
                int prev = Math.max(0, auditTable.getSelectionModel().getSelectedIndex() - 1);
                auditTable.getSelectionModel().select(prev);
                auditTable.scrollTo(prev);
                e.consume();
            }
        });

        resultsSplit.getItems().addAll(auditTable, detailPane);
        resultsSplit.setDividerPositions(0.58);
    }

    private static int statusRank(CheckResult r) {
        return switch (r) {
            case CheckResult.Failure _ -> 0;
            case CheckResult.ExecutionError _ -> 1;
            case CheckResult.Warning _ -> 2;
            case CheckResult.Success _ -> 3;
        };
    }

    private void wireState() {
        state.scanInProgress.addListener((_, _, running) -> {
            scanButton.setDisable(running);
            emptyCtaBtn.setDisable(running);
            scanButton.setText(running ? I18n.get("btn.scanning") : I18n.get("btn.scan"));
        });
        state.scanCompleted.addListener((_, _, done) -> {
            int total = Math.max(1, state.scanTotal.get());
            scanProgressBar.setProgress(done.doubleValue() / total);
        });
        state.progressCaption.addListener((_, _, text) -> progressCaption.setText(text == null ? "" : text));
        state.currentReport.addListener((_, _, report) -> {
            if (report != null) {
                displayReport(report);
            }
        });
        state.jumpToRule = this::jumpToRule;
    }

    public void resetFilters() {
        selectedCategoryFilter = null;
        statusFilter = StatusFilter.ALL;
        segAllBtn.setSelected(true);
        searchField.setText("");
        updateDomainCardStates();
        applyFilter();
    }

    public boolean hasActiveFilters() {
        return selectedCategoryFilter != null
                || statusFilter != StatusFilter.ALL
                || (searchField.getText() != null && !searchField.getText().isBlank());
    }

    private void jumpToRule(RuleId ruleId) {
        state.navigate("POSTURE");
        AuditReport report = state.currentReport.get();
        if (report == null) {
            state.toast(I18n.get("toast.run_scan_first", ruleId.getCode()));
            return;
        }
        AuditRuleEvaluation target = findRuleInItems(ruleId);
        if (target == null) {
            resetFilters();
            target = findRuleInItems(ruleId);
        }
        if (target != null) {
            auditTable.getSelectionModel().select(target);
            auditTable.scrollTo(target);
            auditTable.requestFocus();
        }
    }

    private AuditRuleEvaluation findRuleInItems(RuleId ruleId) {
        for (AuditRuleEvaluation ev : auditTable.getItems()) {
            if (ev.definition().id() == ruleId) {
                return ev;
            }
        }
        return null;
    }

    private void displayReport(AuditReport report) {
        emptyCard.setVisible(false);
        emptyCard.setManaged(false);
        resultsSplit.setVisible(true);
        resultsSplit.setManaged(true);

        ringGauge.setScore(report.globalScore(), report.riskLevel(), I18n.get(report.riskLevel().getI18nKey()));
        passCountLbl.setText("● " + report.passedCount() + "  " + I18n.get("status.success"));
        warnCountLbl.setText("▲ " + report.warningCount() + "  " + I18n.get("status.warning"));
        failCountLbl.setText("✕ " + (report.failedCount() + report.errorCount()) + "  " + I18n.get("status.failure"));
        durationLbl.setText(I18n.get("label.duration", report.scanDurationMs()));

        Map<RuleCategory, double[]> catStats = new EnumMap<>(RuleCategory.class);
        for (RuleCategory cat : RuleCategory.values()) {
            catStats.put(cat, new double[]{0, 0, 0, 0});
        }
        for (AuditRuleEvaluation eval : report.evaluations()) {
            double[] st = catStats.get(eval.definition().category());
            int w = eval.definition().weight();
            st[0] += eval.result().scoreContribution(w);
            st[1] += w;
            if (eval.result().isCompliant()) {
                st[2]++;
            }
            st[3]++;
        }
        for (RuleCategory cat : RuleCategory.values()) {
            double[] st = catStats.get(cat);
            int pct = st[1] == 0 ? 100 : (int) Math.round((st[0] * 100.0) / st[1]);
            domainValues.get(cat).setText(pct + "%  (" + (int) st[2] + "/" + (int) st[3] + ")");
            ProgressBar bar = domainBars.get(cat);
            bar.setProgress(pct / 100.0);
            bar.getStyleClass().removeAll("bar-pass", "bar-warn", "bar-fail");
            bar.getStyleClass().add(pct >= 85 ? "bar-pass" : (pct >= 65 ? "bar-warn" : "bar-fail"));
        }

        RuleId prevSelectedId = auditTable.getSelectionModel().getSelectedItem() != null
                ? auditTable.getSelectionModel().getSelectedItem().definition().id()
                : null;

        baseEvaluations.setAll(report.evaluations());
        applyFilter();

        if (prevSelectedId != null) {
            AuditRuleEvaluation restored = findRuleInItems(prevSelectedId);
            if (restored != null) {
                auditTable.getSelectionModel().select(restored);
                detailPane.showEvaluation(restored, report.endpoint().elevated());
                return;
            }
        }
        if (!auditTable.getItems().isEmpty()) {
            auditTable.getSelectionModel().selectFirst();
        }
    }

    private void updateDomainCardStates() {
        for (RuleCategory cat : RuleCategory.values()) {
            VBox card = domainCards.get(cat);
            card.getStyleClass().remove("active");
            if (selectedCategoryFilter == cat) {
                card.getStyleClass().add("active");
            }
        }
        if (selectedCategoryFilter != null) {
            activeCatChip.setText(I18n.get(selectedCategoryFilter.getI18nKey()) + "  ✕");
            activeCatChip.setVisible(true);
            activeCatChip.setManaged(true);
        } else {
            activeCatChip.setVisible(false);
            activeCatChip.setManaged(false);
        }
    }

    private void applyFilter() {
        String q = searchField.getText() == null ? "" : searchField.getText().trim().toLowerCase(Locale.ROOT);
        RuleCategory cat = selectedCategoryFilter;
        StatusFilter sf = statusFilter;

        filteredEvaluations.setPredicate(ev -> {
            AuditRuleDefinition def = ev.definition();
            if (cat != null && def.category() != cat) {
                return false;
            }
            CheckResult r = ev.result();
            boolean statusOk = switch (sf) {
                case ALL -> true;
                case PASS -> r instanceof CheckResult.Success;
                case WARN -> r instanceof CheckResult.Warning;
                case FAIL_OR_ERROR -> r instanceof CheckResult.Failure || r instanceof CheckResult.ExecutionError;
            };
            if (!statusOk) {
                return false;
            }
            if (q.isEmpty()) {
                return true;
            }
            return def.id().getCode().toLowerCase(Locale.ROOT).contains(q)
                    || I18n.get(def.titleKey()).toLowerCase(Locale.ROOT).contains(q)
                    || I18n.get(def.category().getI18nKey()).toLowerCase(Locale.ROOT).contains(q)
                    || def.cisControlRef().toLowerCase(Locale.ROOT).contains(q)
                    || def.dgssiRef().toLowerCase(Locale.ROOT).contains(q)
                    || (r.message() != null && r.message().toLowerCase(Locale.ROOT).contains(q))
                    || (r.technicalEvidence() != null && r.technicalEvidence().toLowerCase(Locale.ROOT).contains(q));
        });
    }

    private void showExportMenu() {
        AuditReport report = state.currentReport.get();
        if (report == null) {
            state.info(I18n.get("dialog.no_scan"));
            return;
        }
        ContextMenu menu = new ContextMenu();
        MenuItem html = new MenuItem(I18n.get("btn.export_html"));
        html.setOnAction(_ -> state.exportReport(report, "html"));
        MenuItem json = new MenuItem(I18n.get("btn.export_json"));
        json.setOnAction(_ -> state.exportReport(report, "json"));
        MenuItem sarif = new MenuItem(I18n.get("btn.export_sarif"));
        sarif.setOnAction(_ -> state.exportReport(report, "sarif"));
        menu.getItems().addAll(html, json, sarif);
        menu.show(exportButton, javafx.geometry.Side.BOTTOM, 0, 4);
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        headerTitle.setText(I18n.get("nav.posture"));
        ringGauge.setReadyLabel(I18n.get("gauge.ready"));
        segAllBtn.setText(I18n.get("seg.all"));
        segPassBtn.setText(I18n.get("seg.pass"));
        segWarnBtn.setText(I18n.get("seg.warn"));
        segFailBtn.setText(I18n.get("seg.fail"));

        scanButton.setText(state.scanInProgress.get() ? I18n.get("btn.scanning") : I18n.get("btn.scan"));
        exportButton.setText(I18n.get("btn.export_menu"));

        emptyTitleLbl.setText(I18n.get("empty.title"));
        emptySubLbl.setText(I18n.get("empty.subtitle"));
        emptyCtaBtn.setText(I18n.get("empty.cta"));

        updatingPresets = true;
        try {
            AppState.PresetChoice cur = state.preset.get() == null ? AppState.PresetChoice.LIVE : state.preset.get();
            presetCombo.getItems().setAll(
                    new PresetItem(AppState.PresetChoice.LIVE, I18n.get("preset.live")),
                    new PresetItem(AppState.PresetChoice.HARDENED, I18n.get("preset.hardened")),
                    new PresetItem(AppState.PresetChoice.PARTIAL, I18n.get("preset.partial")),
                    new PresetItem(AppState.PresetChoice.COMPROMISED, I18n.get("preset.compromised")));
            for (PresetItem item : presetCombo.getItems()) {
                if (item.choice() == cur) {
                    presetCombo.getSelectionModel().select(item);
                    break;
                }
            }
        } finally {
            updatingPresets = false;
        }

        for (RuleCategory cat : RuleCategory.values()) {
            domainTitles.get(cat).setText(I18n.get(cat.getI18nKey()));
        }
        updateDomainCardStates();

        colId.setText(I18n.get("table.col.id"));
        colRule.setText(I18n.get("table.col.rule"));
        colCategory.setText(I18n.get("table.col.category"));
        colStandards.setText(I18n.get("table.col.standards"));
        colWeight.setText(I18n.get("table.col.weight"));
        colStatus.setText(I18n.get("table.col.status"));
        colDuration.setText(I18n.get("table.col.duration"));

        detailPane.refreshI18n();
        auditTable.refresh();

        AuditReport curReport = state.currentReport.get();
        if (curReport != null) {
            displayReport(curReport);
        }
    }
}
