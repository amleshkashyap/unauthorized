package dev.sentinel.desktop;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import dev.sentinel.core.model.SecurityEvent;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Locale;

import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.Stage;

public class SentinelDesktopApplication extends Application {
    private final HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).build();
    private final ObjectMapper mapper = new ObjectMapper().registerModule(new JavaTimeModule());
    private final TableView<SecurityEvent> table = new TableView<>();
    private final ObservableList<SecurityEvent> events = FXCollections.observableArrayList();
    private final FilteredList<SecurityEvent> filteredEvents = new FilteredList<>(events, event -> true);
    private final SortedList<SecurityEvent> sortedEvents = new SortedList<>(filteredEvents);

    private final Label status = new Label("Enter the local agent key to connect");
    private final Label total = new Label("—"), retained = new Label("—"), dropped = new Label("—");
    private TextField keyField;
    private TextField endpointField;
    private TextField sourceFilter, destinationFilter, deploymentFilter, requestFilter;
    private ComboBox<String> deploymentMode;
    private CheckBox enforcementEnabled;
    private TextField webhookUrl, webhookToken, nftFamily, nftTable, nftSet;
    private Label deploymentStatus;
    private Label nftBlockStatus;
    private TextField manualNftAddress;
    private Button selectedNftBlockButton;
    private HBox manualNftBlockRow;
    private String activeDeploymentMode;
    private String activeNftFamily = "inet", activeNftTable = "sentinel", activeNftSet = "blocked_ips";
    private Timeline refresh;
    private String key;

    @Override public void start(Stage stage) {
        String endpoint = System.getProperty("sentinel.url","http://127.0.0.1:9417");

        Label brand = new Label("◈  SENTINEL");
        brand.getStyleClass().add("brand");

        Label title = new Label("Traffic observatory");
        title.getStyleClass().add("title");

        Label subtitle = new Label("Authenticated request telemetry · local agent");
        subtitle.getStyleClass().add("subtitle");

        VBox heading = new VBox(6,title,subtitle);
        HBox header = new HBox(
                18,
                brand,
                new Separator(javafx.geometry.Orientation.VERTICAL),
                heading
        );
        header.setAlignment(Pos.CENTER_LEFT);
        header.getStyleClass().add("header");

        endpointField = new TextField(endpoint);
        endpointField.setPromptText("http://127.0.0.1:9417");
        endpointField.setPrefWidth(235);

        keyField = new PasswordField();
        keyField.setText(System.getProperty("sentinel.key",""));
        keyField.setPromptText("SENTINEL_API_KEY");
        keyField.setPrefWidth(210);

        Button connect = new Button("Connect");
        connect.getStyleClass().add("primary");
        connect.setOnAction(e-> {
            key = keyField.getText().trim();
            if (!key.isEmpty()) {
                load(agentUrl());
            }
        });

        HBox connection = new HBox(
                9,
                endpointField,
                keyField,
                connect
        );
        connection.setAlignment(Pos.CENTER_RIGHT);
        header.getChildren().add(connection);
        HBox.setHgrow(heading, Priority.ALWAYS);

        HBox stats = new HBox(
                12,
                metric("EVENTS CAPTURED", total),
                metric("RETAINED", retained),
                metric("EVICTED", dropped)
        );
        configureTable();

        HBox toolbar = new HBox(10, status);
        toolbar.setAlignment(Pos.CENTER_LEFT);
        toolbar.getStyleClass().add("toolbar");

        Tab trafficTab = new Tab(
                "Traffic",
                new VBox(14,createFilters(), createTrafficActions(), table)
        );
        trafficTab.setClosable(false);
        VBox.setVgrow(table, Priority.ALWAYS);

        Tab deploymentTab = new Tab("Deployment", createDeploymentPanel());
        deploymentTab.setClosable(false);

        TabPane tabs = new TabPane(trafficTab, deploymentTab);
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        VBox.setVgrow(tabs, Priority.ALWAYS);
        VBox content = new VBox(
                18,
                header,
                stats,
                toolbar,
                tabs
        );
        content.setPadding(new Insets(24));


        Scene scene = new Scene(content, 1280, 760);
        scene.getStylesheets().add(getClass()
                        .getResource("/dev/sentinel/desktop/desktop.css")
                        .toExternalForm());

        stage.setTitle("Sentinel · Traffic observatory");
        stage.setMinWidth(980);
        stage.setMinHeight(640);
        stage.setScene(scene);
        stage.show();

        refresh = new Timeline(new KeyFrame(
                javafx.util.Duration.seconds(3),
                e -> load(agentUrl())
        ));
        refresh.setCycleCount(Timeline.INDEFINITE);
        refresh.play();
    }

    private String agentUrl() {
        return endpointField.getText().trim().replaceAll("/+$","");
    }

    private VBox metric(String caption, Label value) {
        Label cap = new Label(caption);
        cap.getStyleClass().add("metric-caption");
        value.getStyleClass().add("metric-value");
        VBox box = new VBox(10, cap, value);
        box.getStyleClass().add("metric");
        HBox.setHgrow(box, Priority.ALWAYS);
        return box;
    }

    private void configureTable(){
        table.getStyleClass().add("events");
        table.setPlaceholder(new Label("Waiting for authenticated traffic…"));
        col(
                "TIME",
                e -> e.observedAt() == null ? "—" : DateTimeFormatter
                        .ofPattern("HH:mm:ss")
                        .withZone(java.time.ZoneId.systemDefault())
                        .format(e.observedAt()),
                115
        );

        col(
                "SOURCE IP",
                e -> String.valueOf(e.sourceIp()) + ":" + String.valueOf(e.sourcePort()),
                190
        );

        col(
                "DESTINATION",
                e -> String.valueOf(e.destinationIp()) + ":" + String.valueOf(e.destinationPort()),
                200
        );

        col(
                "REQUEST",
                e -> String.valueOf(e.method()) + "  " + String.valueOf(e.path()),
                310
        );

        col(
                "PACKET",
                e -> String.valueOf(e.packetFlag()),
                100
        );

        col(
                "AUTHORIZATION",
                SecurityEvent::authorization,
                180
        );

        col(
                "DEPLOYMENT",
                SecurityEvent::deployment,
                160
        );

        table.setItems(sortedEvents);
        sortedEvents.comparatorProperty().bind(table.comparatorProperty());
        table
                .getSelectionModel()
                .selectedItemProperty()
                .addListener((o,a,b) -> updateManualBlockControls());
    }

    private HBox createTrafficActions(){
        Label hint = new Label("Select a row to block its source address in the active nftables set.");
        hint.getStyleClass().add("deployment-status");
        selectedNftBlockButton = new Button("Block selected source IP");
        selectedNftBlockButton
                .getStyleClass()
                .add("danger");
        selectedNftBlockButton.setOnAction(e -> {
            SecurityEvent selected = table.getSelectionModel().getSelectedItem();
            if(selected != null) {
                blockNftAddress(selected.sourceIp());
            }
        });

        HBox row = new HBox(12, hint, selectedNftBlockButton);
        row.setAlignment(Pos.CENTER_LEFT);
        row.getStyleClass().add("nft-block-toolbar");
        HBox.setHgrow(hint, Priority.ALWAYS);
        updateManualBlockControls();
        return row;
    }

    private HBox createFilters() {
        sourceFilter = filterField("Source IP");
        destinationFilter = filterField("Destination IP or port");
        deploymentFilter = filterField("Deployment");
        requestFilter = filterField("Method or request path");

        sourceFilter
                .textProperty()
                .addListener((o,a,b) -> applyFilters());
        destinationFilter
                .textProperty()
                .addListener((o,a,b) -> applyFilters());
        deploymentFilter
                .textProperty()
                .addListener((o,a,b) -> applyFilters());
        requestFilter
                .textProperty()
                .addListener((o,a,b) -> applyFilters());

        Button clear = new Button("Clear");
        clear.setOnAction(e -> {
            sourceFilter.clear();
            destinationFilter.clear();
            deploymentFilter.clear();
            requestFilter.clear();
        });

        HBox row = new HBox(
                10,
                sourceFilter,
                destinationFilter,
                deploymentFilter,
                requestFilter,
                clear
        );

        row.setAlignment(Pos.CENTER_LEFT);
        row.getStyleClass().add("filter-row");

        HBox.setHgrow(sourceFilter, Priority.ALWAYS);
        HBox.setHgrow(destinationFilter, Priority.ALWAYS);
        HBox.setHgrow(deploymentFilter, Priority.ALWAYS);
        HBox.setHgrow(requestFilter, Priority.ALWAYS);
        return row;
    }

    private TextField filterField(String prompt) {
        TextField field = new TextField();
        field.setPromptText(prompt);
        field.getStyleClass().add("filter-field");
        return field;
    }

    private void applyFilters() {
        String
                source = lower(sourceFilter.getText()),
                destination = lower(destinationFilter.getText()),
                deployment = lower(deploymentFilter.getText()),
                request = lower(requestFilter.getText());

        filteredEvents.setPredicate(event -> contains(event.sourceIp(), source)
                && contains(event.destinationIp() + ":" + event.destinationPort(), destination)
                && contains(event.deployment(), deployment)
                && contains(event.method() + " " + event.path(), request)
        );
    }

    private static String lower(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }

    private static boolean contains(String value, String filter) {
        return filter.isEmpty() || (value != null && value.toLowerCase(Locale.ROOT).contains(filter));
    }

    private VBox createDeploymentPanel() {
        deploymentMode = new ComboBox<>(FXCollections.observableArrayList(
                "observe-only",
                "linux-nftables",
                "nginx-lua",
                "kubernetes-ingress",
                "docker-proxy"
        ));
        deploymentMode.setMaxWidth(Double.MAX_VALUE);
        enforcementEnabled = new CheckBox("Enable enforcement");
        webhookUrl = new TextField();
        webhookUrl.setPromptText("https://private-control-endpoint/api/block");
        webhookToken = new PasswordField();
        webhookToken.setPromptText("Optional bearer token; blank keeps the current token");

        nftFamily = new TextField("inet");
        nftTable = new TextField("sentinel");
        nftSet = new TextField("blocked_ips");
        manualNftAddress = new TextField();
        manualNftAddress.setPromptText("IPv4 or IPv6 address");

        Button manualBlock = new Button("Block IP now");
        manualBlock.getStyleClass().add("danger");
        manualBlock.setOnAction(e -> blockNftAddress(manualNftAddress.getText()));

        nftBlockStatus = new Label("Manual block is available when nftables is the active deployment.");
        nftBlockStatus.getStyleClass().add("deployment-status");

        manualNftBlockRow = new HBox(12, new Label("Manual IP block"), manualNftAddress, manualBlock);
        manualNftBlockRow.setAlignment(Pos.CENTER_LEFT);
        manualNftBlockRow.getStyleClass().add("nft-block-toolbar");
        HBox.setHgrow(manualNftAddress,Priority.ALWAYS);

        deploymentStatus = new Label("Deployment configuration is loaded from the connected agent.");
        deploymentStatus.getStyleClass().add("deployment-status");
        Button save = new Button("Apply deployment settings");
        save.getStyleClass().add("primary");
        save.setOnAction(e -> saveDeploymentSettings());
        deploymentMode
                .valueProperty()
                .addListener((o,a,b) -> updateDeploymentFields());

        GridPane form = new GridPane();
        form.setHgap(14);
        form.setVgap(14);
        form.addRow(0,new Label("Deployment model"), deploymentMode);
        form.add(enforcementEnabled,1, 1);
        form.addRow(2,new Label("Webhook URL"), webhookUrl);
        form.addRow(3,new Label("Webhook bearer token"), webhookToken);
        form.addRow(4,new Label("nftables family"), nftFamily);
        form.addRow(5,new Label("nftables table"), nftTable);
        form.addRow(6,new Label("nftables set"), nftSet);

        ColumnConstraints labels = new ColumnConstraints();
        labels.setMinWidth(190);
        ColumnConstraints values = new ColumnConstraints();
        values.setHgrow(Priority.ALWAYS);
        form.getColumnConstraints().addAll(labels, values);
        Label notice = new Label("Runtime settings apply immediately and reset to application.yml when the agent restarts. The default decision engine is OBSERVE; an adapter acts only when a policy returns BLOCK. nftables also needs nft, a pre-created set, and suitable Linux privileges.");
        notice.setWrapText(true);

        VBox panel = new VBox(
                18,
                new Label("Configure enforcement"),
                new Label("Choose the deployment boundary and its target parameters. Enforcement stays off until explicitly enabled."),
                form,
                save,
                deploymentStatus,
                notice,
                manualNftBlockRow,
                nftBlockStatus
        );

        panel.setPadding(new Insets(24));
        panel.getStyleClass().add("deployment-panel");
        updateDeploymentFields();
        return panel;
    }

    private void updateDeploymentFields() {
        String mode = deploymentMode.getValue();
        boolean nft = "linux-nftables".equals(mode);
        boolean webhook = mode != null && List.of("nginx-lua", "kubernetes-ingress", "docker-proxy").contains(mode);
        setControlAvailable(webhookUrl, webhook);
        setControlAvailable(webhookToken, webhook);
        setControlAvailable(nftFamily, nft);
        setControlAvailable(nftTable, nft);
        setControlAvailable(nftSet, nft);
        enforcementEnabled.setDisable("observe-only".equals(mode));
        if ("observe-only".equals(mode)) {
            enforcementEnabled.setSelected(false);
        }
    }

    private void setControlAvailable(javafx.scene.Node node, boolean available) {
        node.setDisable(!available);
        node.setManaged(available);
        node.setVisible(available);
    }

    private void updateManualBlockControls(){
        boolean nftActive = "linux-nftables".equals(activeDeploymentMode);
        if (selectedNftBlockButton != null) {
            selectedNftBlockButton.setDisable(!nftActive || table.getSelectionModel().getSelectedItem() == null);
        }

        if (manualNftBlockRow != null) {
            manualNftBlockRow.setVisible(nftActive);
            manualNftBlockRow.setManaged(nftActive);
        }

        if (nftBlockStatus != null) {
            nftBlockStatus.setVisible(nftActive);
            nftBlockStatus.setManaged(nftActive);
        }
    }

    private void loadDeploymentSettings() {
        activeDeploymentMode = null;
        updateManualBlockControls();

        try {
            var request = HttpRequest
                    .newBuilder(URI.create(agentUrl() + "/api/config"))
                    .header("X-Sentinel-Key", key)
                    .GET()
                    .timeout(Duration.ofSeconds(4))
                    .build();
            client
                    .sendAsync(request, HttpResponse.BodyHandlers.ofString())
                    .thenAccept(response -> {
                        if (response.statusCode() != 200) {
                            return;
                        }
                        try {
                            var config = mapper.readTree(response.body());
                            Platform.runLater(() -> {
                                activeDeploymentMode = config.path("deploymentMode").asText("observe-only");
                                activeNftFamily = config.path("nftFamily").asText("inet");
                                activeNftTable = config.path("nftTable").asText("sentinel");
                                activeNftSet = config.path("nftSet").asText("blocked_ips");
                                deploymentMode.setValue(activeDeploymentMode);
                                enforcementEnabled.setSelected(config.path("enforcementEnabled").asBoolean(false));
                                webhookUrl.setText(config.path("webhookUrl").asText(""));
                                webhookToken.clear();
                                webhookToken.setPromptText(config.path("webhookTokenConfigured").asBoolean(false) ? "Token configured; blank keeps it" : "Optional bearer token");
                                nftFamily.setText(activeNftFamily);
                                nftTable.setText(activeNftTable);
                                nftSet.setText(activeNftSet);
                                updateDeploymentFields();
                                updateManualBlockControls();
                            });
                        } catch(Exception ignored) {
                            // pass
                        }
                    });
        } catch(Exception ignored) {
            // pass
        }
    }

    private void blockNftAddress(String address) {
        if (!"linux-nftables".equals(activeDeploymentMode)) {
            nftBlockStatus.setText("Set linux-nftables as the active deployment first.");
            return;
        }
        String candidate = address == null ? "" : address.trim();
        Alert confirmation = new Alert(
                Alert.AlertType.CONFIRMATION,
                "Add " + candidate + " to active nftables set " + activeNftFamily + "/" + activeNftTable + "/" + activeNftSet + "? This takes effect immediately.",
                ButtonType.CANCEL,
                ButtonType.OK
        );

        confirmation.setHeaderText("Confirm manual IP block");
        if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
            return;
        }

        try {
            String body = mapper.writeValueAsString(java.util.Map.of("address", candidate));

            var request = HttpRequest
                    .newBuilder(URI.create(agentUrl() + "/api/enforcement/nftables/block"))
                    .header("X-Sentinel-Key", key)
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body))
                    .timeout(Duration.ofSeconds(6))
                    .build();

            nftBlockStatus.setText("Adding address to nftables…");
            client.sendAsync(request, HttpResponse.BodyHandlers.ofString()).thenAccept(response -> Platform.runLater(() -> {
                if (response.statusCode() < 200 || response.statusCode() >= 300) {
                    nftBlockStatus.setText("Block failed · HTTP " + response.statusCode() + " · " + response.body());
                    return;
                }
                try {
                    String blocked = mapper.readTree(response.body()).path("blockedAddress").asText(candidate);
                    nftBlockStatus.setText("Blocked " + blocked + " in " + activeNftFamily + "/" + activeNftTable + "/" + activeNftSet);
                    manualNftAddress.clear();
                } catch(Exception parseFailure) {
                    nftBlockStatus.setText("Address added to nftables.");
                }
            })).exceptionally(error -> {
                Platform.runLater(() -> nftBlockStatus.setText("Agent unreachable · " + error.getMessage()));
                return null;
            });
        } catch(Exception error) {
            nftBlockStatus.setText("Invalid address or agent URL · " + error.getMessage());
        }
    }

    private void saveDeploymentSettings() {
        if (enforcementEnabled.isSelected()) {
            Alert confirmation = new Alert(
                    Alert.AlertType.CONFIRMATION,
                    "Enable the selected enforcement adapter? A BLOCK decision can change host firewall or proxy policy.",
                    ButtonType.CANCEL,
                    ButtonType.OK
            );
            confirmation.setHeaderText("Confirm active enforcement");
            if (confirmation.showAndWait().orElse(ButtonType.CANCEL) != ButtonType.OK) {
                return;
            }
        }
        try {
            var payload = new DeploymentUpdateRequest(
                    deploymentMode.getValue(),
                    enforcementEnabled.isSelected(),
                    webhookUrl.getText(),
                    webhookToken.getText(),
                    nftFamily.getText(),
                    nftTable.getText(),
                    nftSet.getText()
            );

            var request = HttpRequest
                    .newBuilder(URI.create(agentUrl() + "/api/config/deployment"))
                    .header("X-Sentinel-Key", key)
                    .header("Content-Type", "application/json")
                    .PUT(HttpRequest.BodyPublishers.ofString(mapper.writeValueAsString(payload)))
                    .timeout(Duration.ofSeconds(6))
                    .build();

            deploymentStatus.setText("Applying configuration…");
            client
                    .sendAsync(request,HttpResponse.BodyHandlers.ofString())
                    .thenAccept(response -> Platform.runLater(() -> {
                        if (response.statusCode() < 200 || response.statusCode() >= 300) {
                            deploymentStatus.setText("Could not apply settings · HTTP " + response.statusCode() + " · " + response.body());
                            return;
                        }
                        activeDeploymentMode = deploymentMode.getValue();
                        webhookToken.clear();
                        deploymentStatus.setText("Deployment settings applied · enforcement " + (enforcementEnabled.isSelected() ? "enabled" : "disabled"));
                        updateManualBlockControls();
                        loadDeploymentSettings();
                    })).exceptionally(error -> {
                Platform.runLater(() -> deploymentStatus.setText("Agent unreachable · " + error.getMessage()));
                return null;
            });
        } catch(Exception error) {
            deploymentStatus.setText("Invalid configuration · " + error.getMessage());
        }
    }

    private record DeploymentUpdateRequest(
            String deploymentMode,
            boolean enforcementEnabled,
            String webhookUrl,
            String webhookToken,
            String nftFamily,
            String nftTable,
            String nftSet) { }

    private void col(
            String name,
            java.util.function.Function<SecurityEvent,String> f,
            double width
    ) {
        TableColumn<SecurityEvent,String> c = new TableColumn<>(name);
        c.setCellValueFactory(d -> new SimpleStringProperty(f.apply(d.getValue())));
        c.setPrefWidth(width);
        table.getColumns().add(c);
    }

    private void load(String endpoint) {
        if(key == null || key.isBlank()) {
            return;
        }
        try {
            var request = HttpRequest
                    .newBuilder(URI.create(endpoint + "/api/events?limit=200"))
                    .header("X-Sentinel-Key",key)
                    .GET()
                    .timeout(Duration.ofSeconds(5))
                    .build();
            client
                    .sendAsync(request, HttpResponse.BodyHandlers.ofString())
                    .thenAccept(response -> {
                        if (response.statusCode() != 200) {
                            Platform.runLater(() -> status.setText("Connection failed · HTTP " + response.statusCode()));
                            return;
                        }
                        try {
                            var latest = mapper.readValue(response.body(), new TypeReference<List<SecurityEvent>>(){});
                            Platform.runLater(() -> {
                                events.setAll(latest);
                                status.setText("Connected · refreshed " + LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm:ss")));
                                loadStats(endpoint);
                            });
                        } catch(Exception ex) {
                            Platform.runLater(() -> status.setText("Could not read events · " + ex.getMessage()));
                        }}).exceptionally(error -> {
                            Platform.runLater(() -> status.setText("Agent unreachable · " + error.getMessage()));
                            return null;
                        });
        } catch(Exception e) {
            status.setText("Invalid local agent URL");
        }
    }

    private void loadStats(String endpoint) {
        try {
            var request = HttpRequest
                    .newBuilder(URI.create(endpoint+"/api/stats"))
                    .header("X-Sentinel-Key",key)
                    .GET()
                    .timeout(Duration.ofSeconds(3))
                    .build();

            client.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                    .thenAccept(response -> {
                if (response.statusCode() != 200) {
                    return;
                }
                try {
                    var data = mapper.readTree(response.body());
                    Platform.runLater(() -> {
                        total.setText(data.path("received").asText("0"));
                        retained.setText(data.path("retained").asText("0"));
                        dropped.setText(data.path("dropped").asText("0"));
                    });
                } catch(Exception ignored) {
                    // pass
                }
            });
        } catch(Exception ignored) {
            // pass
        }
    }

    @Override public void stop() {
        if(refresh != null) {
            refresh.stop();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
