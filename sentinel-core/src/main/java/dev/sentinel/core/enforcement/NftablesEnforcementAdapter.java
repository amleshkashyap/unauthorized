package dev.sentinel.core.enforcement;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.model.SecurityEvent;
import java.net.InetAddress;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.TimeUnit;

/** Adds blocked source addresses to a pre-created nftables set. Requires explicit opt-in and host privileges. */
public final class NftablesEnforcementAdapter implements EnforcementAdapter {
    private final String family, table, set;

    public NftablesEnforcementAdapter(String family, String table, String set) {
        this.family = identifier(family);
        this.table = identifier(table);
        this.set = identifier(set);
    }

    @Override public String deployment(){
        return "linux-nftables";
    }

    @Override public void apply(SecurityEvent event, Decision decision) {
        if (decision.action() != Decision.Action.BLOCK || event.sourceIp() == null) {
            return;
        }
        String address = canonicalIp(event.sourceIp());
        List<String> command = List.of(
                "nft",
                "add",
                "element",
                family,
                table,
                set,
                "{",
                address,
                "}"
        );

        try {
            Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
            boolean done = process.waitFor(Duration.ofSeconds(3).toMillis(), TimeUnit.MILLISECONDS);
            if(!done) {
                process.destroyForcibly();
                throw new IllegalStateException("nft command timed out");
            }

            if(process.exitValue() != 0) {
                throw new IllegalStateException("nft command failed with exit code " + process.exitValue());
            }
        } catch(InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("nft command interrupted", e);
        } catch(java.io.IOException e) {
            throw new IllegalStateException("Could not start nft; confirm it is installed", e);
        }
    }

    private static String identifier(String value) {
        if (value == null || !value.matches("[A-Za-z0-9_.-]{1,64}")) {
            throw new IllegalArgumentException("Invalid nftables identifier");
        }
        return value;
    }

    private static String canonicalIp(String value) {
        if(!value.matches("[0-9a-fA-F:.]{2,64}")) {
            throw new IllegalArgumentException("Not an IP literal");
        }
        try {
            return InetAddress.getByName(value).getHostAddress();
        } catch(Exception e) {
            throw new IllegalArgumentException("Invalid IP address",e);
        }
    }
}