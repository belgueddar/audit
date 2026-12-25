package ma.ormvaa.cyberaudit.ui.fx;

import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.input.KeyCode;
import javafx.scene.layout.ColumnConstraints;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.VBox;
import ma.ormvaa.cyberaudit.i18n.I18n;
import ma.ormvaa.cyberaudit.model.EndpointProfile;
import ma.ormvaa.cyberaudit.model.NetworkInterfaceInfo;

import java.util.Locale;

/**
 * JavaFX Endpoint & Network Telemetry view: Host identity, Hardware profile, SHA-256 fingerprint card,
 * and searchable network interfaces table backed by OSHI FFM telemetry.
 */
public final class EndpointView implements FxView {

    private final AppState state;
    private final VBox root = new VBox(12);

    private final Label headerTitle = FxKit.label("", "title");
    private final TextField nicSearchField = new TextField();

    private final Label hostCardTitle = FxKit.label("", "h2");
    private final Label hostCardBody = FxKit.wrapped("—", "muted");

    private final Label hwCardTitle = FxKit.label("", "h2");
    private final Label hwCardBody = FxKit.wrapped("—", "muted");

    private final Label fpCardTitle = FxKit.label("", "h2");
    private final Button copyFpBtn = new Button();
    private final Label fpHashLabel = FxKit.wrapped("—", "mono", "text-accent");
    private final Label fpMetaLabel = FxKit.wrapped("", "muted");

    private final ObservableList<NetworkInterfaceInfo> baseNics = FXCollections.observableArrayList();
    private final FilteredList<NetworkInterfaceInfo> filteredNics = new FilteredList<>(baseNics, _ -> true);
    private final TableView<NetworkInterfaceInfo> nicTable = new TableView<>();

    private TableColumn<NetworkInterfaceInfo, String> colIface;
    private TableColumn<NetworkInterfaceInfo, String> colDisplay;
    private TableColumn<NetworkInterfaceInfo, String> colMac;
    private TableColumn<NetworkInterfaceInfo, String> colIpv4;
    private TableColumn<NetworkInterfaceInfo, String> colIpv6;
    private TableColumn<NetworkInterfaceInfo, Number> colMtu;
    private TableColumn<NetworkInterfaceInfo, Number> colSpeed;
    private TableColumn<NetworkInterfaceInfo, String> colState;

    public EndpointView(AppState state) {
        this.state = state;
        buildUi();
        state.endpoint.addListener((_, _, ep) -> renderEndpoint(ep));
        refreshI18n();
        if (state.endpoint.get() != null) {
            renderEndpoint(state.endpoint.get());
        }
    }

    private void buildUi() {
        nicSearchField.setPrefWidth(250);
        nicSearchField.setPromptText("eth0, wlan0, IPv4, MAC...");
        nicSearchField.textProperty().addListener((_, _, _) -> applyNicFilter());

        HBox top = new HBox(10, headerTitle, FxKit.spacer(), nicSearchField);
        top.setAlignment(Pos.CENTER_LEFT);

        // 3 info cards
        GridPane cardsGrid = new GridPane();
        cardsGrid.setHgap(12);
        for (int i = 0; i < 3; i++) {
            ColumnConstraints cc = new ColumnConstraints();
            cc.setPercentWidth(100.0 / 3.0);
            cc.setHgrow(Priority.ALWAYS);
            cardsGrid.getColumnConstraints().add(cc);
        }

        VBox hostCard = FxKit.card(hostCardTitle, hostCardBody);
        VBox hwCard = FxKit.card(hwCardTitle, hwCardBody);

        copyFpBtn.getStyleClass().add("btn-ghost");
        copyFpBtn.setOnAction(_ -> {
            EndpointProfile ep = state.endpoint.get();
            if (ep != null && ep.hardwareFingerprintSha256() != null) {
                FxKit.copyToClipboard(ep.hardwareFingerprintSha256());
                state.toast(I18n.get("toast.copied"));
            }
        });
        HBox fpHeader = new HBox(8, fpCardTitle, FxKit.spacer(), copyFpBtn);
        fpHeader.setAlignment(Pos.CENTER_LEFT);
        VBox fpCard = FxKit.card(fpHeader, fpHashLabel, fpMetaLabel);

        cardsGrid.add(hostCard, 0, 0);
        cardsGrid.add(hwCard, 1, 0);
        cardsGrid.add(fpCard, 2, 0);

        // NIC Table
        colIface = new TableColumn<>();
        colIface.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().name()));
        colIface.setPrefWidth(95);

        colDisplay = new TableColumn<>();
        colDisplay.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().displayName()));
        colDisplay.setPrefWidth(160);

        colMac = new TableColumn<>();
        colMac.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().macAddress()));
        colMac.setPrefWidth(135);

        colIpv4 = new TableColumn<>();
        colIpv4.setCellValueFactory(c -> new SimpleStringProperty(String.join(", ", c.getValue().ipv4Addresses())));
        colIpv4.setPrefWidth(140);

        colIpv6 = new TableColumn<>();
        colIpv6.setCellValueFactory(c -> new SimpleStringProperty(String.join(", ", c.getValue().ipv6Addresses())));
        colIpv6.setPrefWidth(175);

        colMtu = new TableColumn<>();
        colMtu.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().mtu()));
        colMtu.setPrefWidth(70);

        colSpeed = new TableColumn<>();
        colSpeed.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().speedMbps()));
        colSpeed.setPrefWidth(90);

        colState = new TableColumn<>();
        colState.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().up() ? "UP" : "DOWN"));
        colState.setCellFactory(_ -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                setText(null);
                if (empty || item == null) {
                    setGraphic(null);
                } else {
                    setGraphic(FxKit.chip(item, "UP".equals(item) ? "pass" : "neutral"));
                }
            }
        });
        colState.setPrefWidth(82);

        nicTable.getColumns().add(colIface);
        nicTable.getColumns().add(colDisplay);
        nicTable.getColumns().add(colMac);
        nicTable.getColumns().add(colIpv4);
        nicTable.getColumns().add(colIpv6);
        nicTable.getColumns().add(colMtu);
        nicTable.getColumns().add(colSpeed);
        nicTable.getColumns().add(colState);
        nicTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY_FLEX_LAST_COLUMN);

        SortedList<NetworkInterfaceInfo> sorted = new SortedList<>(filteredNics);
        sorted.comparatorProperty().bind(nicTable.comparatorProperty());
        nicTable.setItems(sorted);

        nicTable.setOnKeyPressed(e -> {
            int count = nicTable.getItems().size();
            if (count == 0) {
                return;
            }
            if (e.getCode() == KeyCode.J) {
                int next = Math.min(count - 1, nicTable.getSelectionModel().getSelectedIndex() + 1);
                nicTable.getSelectionModel().select(next);
                nicTable.scrollTo(next);
                e.consume();
            } else if (e.getCode() == KeyCode.K) {
                int prev = Math.max(0, nicTable.getSelectionModel().getSelectedIndex() - 1);
                nicTable.getSelectionModel().select(prev);
                nicTable.scrollTo(prev);
                e.consume();
            }
        });

        VBox.setVgrow(nicTable, Priority.ALWAYS);
        root.getChildren().addAll(top, cardsGrid, nicTable);
    }

    private void renderEndpoint(EndpointProfile ep) {
        if (ep == null) {
            return;
        }
        hostCardBody.setText(
                I18n.get("endpoint.label.host") + ": " + ep.hostname() + "\n"
                + I18n.get("endpoint.label.os") + ": " + ep.osName() + " (" + ep.architecture() + ")\n"
                + "Build: " + ep.osBuild() + "\n"
                + I18n.get("endpoint.label.user") + ": " + ep.currentUser());

        String ramGb = String.format(Locale.ROOT, "%.1f GB",
                ep.totalMemoryBytes() / (1024.0 * 1024.0 * 1024.0));
        hwCardBody.setText(
                I18n.get("endpoint.label.vendor") + ": " + ep.manufacturer() + " " + ep.model() + "\n"
                + I18n.get("endpoint.label.cpu") + ": " + ep.cpuName()
                + " (" + I18n.get("report.card.cores", ep.logicalCores()) + ")\n"
                + I18n.get("endpoint.label.memory") + ": " + ramGb + "\n"
                + I18n.get("endpoint.label.uptime") + ": " + ep.uptimeSeconds() + " s");

        String rawFp = ep.hardwareFingerprintSha256() != null ? ep.hardwareFingerprintSha256() : "";
        String wrappedFp = rawFp.length() > 32 ? rawFp.substring(0, 32) + "\n" + rawFp.substring(32) : rawFp;
        fpHashLabel.setText(wrappedFp);
        fpMetaLabel.setText(I18n.get("endpoint.label.elevated") + ": " + ep.elevated()
                + "  ·  " + I18n.get("endpoint.label.nics") + ": " + ep.networkInterfaces().size());

        baseNics.setAll(ep.networkInterfaces());
        applyNicFilter();
    }

    private void applyNicFilter() {
        String q = nicSearchField.getText() == null ? "" : nicSearchField.getText().trim().toLowerCase(Locale.ROOT);
        filteredNics.setPredicate(nif -> {
            if (q.isEmpty()) {
                return true;
            }
            return nif.name().toLowerCase(Locale.ROOT).contains(q)
                    || nif.displayName().toLowerCase(Locale.ROOT).contains(q)
                    || nif.macAddress().toLowerCase(Locale.ROOT).contains(q)
                    || String.join(", ", nif.ipv4Addresses()).toLowerCase(Locale.ROOT).contains(q)
                    || String.join(", ", nif.ipv6Addresses()).toLowerCase(Locale.ROOT).contains(q);
        });
    }

    @Override
    public Parent root() {
        return root;
    }

    @Override
    public void refreshI18n() {
        headerTitle.setText(I18n.get("tab.endpoint"));
        hostCardTitle.setText(I18n.get("endpoint.card.host"));
        hwCardTitle.setText(I18n.get("endpoint.card.hardware"));
        fpCardTitle.setText(I18n.get("endpoint.card.fingerprint"));
        copyFpBtn.setText(I18n.get("btn.copy"));

        colIface.setText(I18n.get("endpoint.nic.col.name"));
        colDisplay.setText(I18n.get("endpoint.nic.col.display"));
        colMac.setText(I18n.get("endpoint.nic.col.mac"));
        colIpv4.setText(I18n.get("endpoint.nic.col.ipv4"));
        colIpv6.setText(I18n.get("endpoint.nic.col.ipv6"));
        colMtu.setText(I18n.get("endpoint.nic.col.mtu"));
        colSpeed.setText(I18n.get("endpoint.nic.col.speed"));
        colState.setText(I18n.get("endpoint.nic.col.status"));

        nicTable.refresh();
        if (state.endpoint.get() != null) {
            renderEndpoint(state.endpoint.get());
        }
    }
}
