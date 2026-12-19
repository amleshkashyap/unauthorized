package dev.sentinel.core.enforcement;

import dev.sentinel.core.decision.Decision;
import dev.sentinel.core.model.SecurityEvent;

import java.net.Inet6Address;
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
        blockAddress(event.sourceIp());
    }

    /** Manually add an IPv4 or IPv6 address to the configured pre-created nftables set. */
    public String blockAddress(String value) {
        String address = canonicalIp(value);
        List<String> command = List.of(
                "sudo",
                "-n",
                "/usr/sbin/nft",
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
            System.out.println("Running process with command: " + command);
            boolean done = process.waitFor(Duration.ofSeconds(3).toMillis(), TimeUnit.MILLISECONDS);
            if(!done) {
                System.out.println("Failed to launch process: " + done);
                process.destroyForcibly();
                throw new IllegalStateException("nft command timed out");
            }

            if(process.exitValue() != 0) {
                System.out.println("Process failed with non-zero code: " + process.exitValue());
                throw new IllegalStateException("nft command failed with exit code " + process.exitValue());
            }
            System.out.println("Successfully blocked IP: " + address);
            return address;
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
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException("An IP address is required");
        }

        if(value.matches("[0-9.]+")) {
            String[] octets = value.split("\\.",-1);
            if (octets.length != 4) {
                throw new IllegalArgumentException("IPv4 address must have four octets");
            }
            StringBuilder canonical = new StringBuilder();
            for (String octet: octets) {
                if(octet.isEmpty() || octet.length() > 3) {
                    throw new IllegalArgumentException("Invalid IPv4 address");
                }
                int number;
                try {
                    number = Integer.parseInt(octet);
                } catch(NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid IPv4 address",e);
                }
                if (number > 255) {
                    throw new IllegalArgumentException("Invalid IPv4 address");
                }
                if (canonical.length() > 0) {
                    canonical.append('.');
                }
                canonical.append(number);
            }
            return canonical.toString();
        }

        if (!value.contains(":") || !value.matches("[0-9a-fA-F:.]{2,64}")) {
            throw new IllegalArgumentException("Not an IPv4 or IPv6 literal");
        }

        try {
            InetAddress address = InetAddress.getByName(value);
            if (!(address instanceof Inet6Address)) {
                throw new IllegalArgumentException("Not an IPv6 literal");
            }
            return address.getHostAddress();
        } catch(IllegalArgumentException e) {
            throw e;
        } catch(Exception e) {
            throw new IllegalArgumentException("Invalid IPv6 address",e);
        }
    }
}