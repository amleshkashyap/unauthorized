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
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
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
    private final Label status = new Label("Enter the local agent key to connect");
    private final Label total = new Label("—"), retained = new Label("—"), dropped = new Label("—");
    private TextField keyField;
    private TextField endpointField;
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

        VBox content = new VBox(
                18,
                header,
                stats,
                toolbar,
                table
        );
        content.setPadding(new Insets(24));
        VBox.setVgrow(table, Priority.ALWAYS);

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
    }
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
                    .newBuilder(URI.create(endpoint+"/api/events?limit=200"))
                    .header("X-Sentinel-Key", key)
                    .GET()
                    .timeout(Duration.ofSeconds(5))
                    .build();

            client.sendAsync(request, HttpResponse.BodyHandlers.ofString())
                    .thenAccept(response -> {
                if (response.statusCode() != 200) {
                    Platform.runLater(()->status.setText("Connection failed · HTTP " + response.statusCode()));
                    return;
                }
                try {
                    var events = mapper.readValue(response.body(),new TypeReference<List<SecurityEvent>>() {
                        // pass
                    });

                    Platform.runLater(() -> {
                        table.setItems(FXCollections.observableArrayList(events));
                        status.setText("Connected · refreshed " + LocalTime
                                .now().
                                format(DateTimeFormatter.ofPattern("HH:mm:ss")));
                        loadStats(endpoint);
                    });
                } catch(Exception ex) {
                    Platform.runLater(() -> status.setText("Could not read events · " + ex.getMessage()));
                }
            }).exceptionally(error -> {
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
