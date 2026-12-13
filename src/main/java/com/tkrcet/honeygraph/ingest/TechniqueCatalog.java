package com.tkrcet.honeygraph.ingest;

import com.tkrcet.honeygraph.model.KillChainStage;
import com.tkrcet.honeygraph.model.Severity;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Rule-based mapping of observed attacker behaviour to MITRE ATT&CK techniques and
 * Cyber Kill Chain stages.
 */
@Component
public class TechniqueCatalog {

    public record Technique(String id, String name, String tactic, KillChainStage stage, Severity severity) {
    }

    private record CommandRule(Pattern pattern, String techniqueId) {
    }

    private final Map<String, Technique> techniques = new LinkedHashMap<>();
    private final List<CommandRule> commandRules;

    public TechniqueCatalog() {
        add("T1595", "Active Scanning", "Reconnaissance", KillChainStage.RECONNAISSANCE, Severity.LOW);
        add("T1046", "Network Service Discovery", "Discovery", KillChainStage.RECONNAISSANCE, Severity.LOW);
        add("T1110.001", "Brute Force: Password Guessing", "Credential Access", KillChainStage.DELIVERY, Severity.MEDIUM);
        add("T1110.004", "Brute Force: Credential Stuffing", "Credential Access", KillChainStage.DELIVERY, Severity.MEDIUM);
        add("T1078", "Valid Accounts", "Initial Access", KillChainStage.EXPLOITATION, Severity.HIGH);
        add("T1190", "Exploit Public-Facing Application", "Initial Access", KillChainStage.EXPLOITATION, Severity.HIGH);
        add("T1059.004", "Command Interpreter: Unix Shell", "Execution", KillChainStage.EXPLOITATION, Severity.MEDIUM);
        add("T1082", "System Information Discovery", "Discovery", KillChainStage.EXPLOITATION, Severity.LOW);
        add("T1033", "System Owner/User Discovery", "Discovery", KillChainStage.EXPLOITATION, Severity.LOW);
        add("T1105", "Ingress Tool Transfer", "Command and Control", KillChainStage.INSTALLATION, Severity.HIGH);
        add("T1222.002", "File Permissions Modification", "Defense Evasion", KillChainStage.INSTALLATION, Severity.MEDIUM);
        add("T1053.003", "Scheduled Task: Cron", "Persistence", KillChainStage.INSTALLATION, Severity.HIGH);
        add("T1098.004", "Account Manipulation: SSH Authorized Keys", "Persistence", KillChainStage.INSTALLATION, Severity.CRITICAL);
        add("T1070.004", "Indicator Removal: File Deletion", "Defense Evasion", KillChainStage.INSTALLATION, Severity.MEDIUM);
        add("T1071.001", "Application Layer Protocol: Web", "Command and Control", KillChainStage.COMMAND_AND_CONTROL, Severity.HIGH);
        add("T1571", "Non-Standard Port", "Command and Control", KillChainStage.COMMAND_AND_CONTROL, Severity.MEDIUM);
        add("T1496", "Resource Hijacking (Cryptomining)", "Impact", KillChainStage.ACTIONS_ON_OBJECTIVES, Severity.CRITICAL);
        add("T1498", "Network Denial of Service", "Impact", KillChainStage.ACTIONS_ON_OBJECTIVES, Severity.CRITICAL);
        add("T1021.004", "Remote Services: SSH (Lateral Movement)", "Lateral Movement", KillChainStage.ACTIONS_ON_OBJECTIVES, Severity.HIGH);
        add("T1489", "Service Stop", "Impact", KillChainStage.ACTIONS_ON_OBJECTIVES, Severity.HIGH);

        commandRules = List.of(
                rule("\\b(uname|lscpu|nproc)\\b|/proc/cpuinfo|/proc/meminfo|free -m", "T1082"),
                rule("\\b(whoami|id|w|last)\\b", "T1033"),
                rule("\\b(wget|curl|tftp|ftpget)\\b", "T1105"),
                rule("chmod\\s+(\\+x|7[0-7][0-7])", "T1222.002"),
                rule("crontab|/etc/cron", "T1053.003"),
                rule("authorized_keys", "T1098.004"),
                rule("rm\\s+-rf?\\s+(/var/log|~/.bash_history|/tmp/\\.)|history\\s+-c|unset\\s+HISTFILE", "T1070.004"),
                rule("xmrig|minerd|stratum\\+tcp|cryptonight|monero|\\.miner", "T1496"),
                rule("\\b(hping3|slowloris)\\b|udpflood|synflood|\\bddos\\b", "T1498"),
                rule("\\bssh\\s+\\S+@|sshpass|masscan|zmap", "T1021.004"),
                rule("pkill|killall|systemctl\\s+stop|service\\s+\\S+\\s+stop", "T1489"),
                rule(":\\d{4,5}/|nc\\s+\\S+\\s+\\d{4,5}", "T1571"));
    }

    private void add(String id, String name, String tactic, KillChainStage stage, Severity severity) {
        techniques.put(id, new Technique(id, name, tactic, stage, severity));
    }

    private static CommandRule rule(String regex, String techniqueId) {
        return new CommandRule(Pattern.compile(regex, Pattern.CASE_INSENSITIVE), techniqueId);
    }

    public Optional<Technique> find(String id) {
        return Optional.ofNullable(techniques.get(id));
    }

    public Collection<Technique> all() {
        return techniques.values();
    }

    /** Maps a single shell command to the ATT&CK techniques it evidences. */
    public Set<String> classifyCommand(String command) {
        Set<String> found = new LinkedHashSet<>();
        if (command == null || command.isBlank()) {
            return found;
        }
        found.add("T1059.004");
        for (CommandRule r : commandRules) {
            if (r.pattern().matcher(command).find()) {
                found.add(r.techniqueId());
            }
        }
        return found;
    }
}
