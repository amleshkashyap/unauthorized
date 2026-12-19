package dev.sentinel.starter;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("sentinel.capture")
public class SentinelProperties {
    private boolean enabled = true;
    private String deployment = "spring-application";
    private String mode = "observe-only";
    private boolean enforcementEnabled = false;
    private String webhookUrl = "";
    private String webhookToken = "";
    private String agentUrl = "";
    private String agentApiKey = "";
    private String nftFamily = "inet";
    String nftTable = "sentinel";
    String nftSet = "blocked_ips";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean value) {
        enabled=value;
    }

    public String getDeployment() {
        return deployment;
    }

    public void setDeployment(String value) {
        deployment = value;
    }

    public String getMode() {
        return mode;
    }

    public void setMode(String value) {
        mode = value;
    }

    public boolean isEnforcementEnabled() {
        return enforcementEnabled;
    }

    public void setEnforcementEnabled(boolean value) {
        enforcementEnabled = value;
    }

    public String getWebhookUrl() {
        return webhookUrl;
    }

    public void setWebhookUrl(String value) {
        webhookUrl = value;
    }

    public String getWebhookToken() {
        return webhookToken;
    }

    public void setWebhookToken(String value) {
        webhookToken = value;
    }

    public String getAgentUrl() {
        return agentUrl;
    }

    public void setAgentUrl(String value) {
        agentUrl = value;
    }

    public String getAgentApiKey() {
        return agentApiKey;
    }

    public void setAgentApiKey(String value) {
        agentApiKey = value;
    }

    public String getNftFamily() {
        return nftFamily;
    }

    public void setNftFamily(String value) {
        nftFamily = value;
    }

    public String getNftTable() {
        return nftTable;
    }

    public void setNftTable(String value) {
        nftTable = value;
    }

    public String getNftSet() {
        return nftSet;
    }

    public void setNftSet(String value) {
        nftSet = value;
    }
}
