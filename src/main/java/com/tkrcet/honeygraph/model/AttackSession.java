package com.tkrcet.honeygraph.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** A normalised attacker session, enriched with ATT&CK techniques and Cyber Kill Chain stages. */
@JsonIgnoreProperties(ignoreUnknown = true)
public class AttackSession {

    private String id;
    private String honeypotId;
    private String srcIp;
    private String country;
    private String countryCode;
    private String asn;
    private String service;
    private String protocol;
    private Integer port;
    private Instant timestamp;
    private Double durationSec;
    private int loginAttempts;
    private boolean loginSuccess;
    private List<String> credentials = new ArrayList<>();
    private List<String> commands = new ArrayList<>();
    private List<RawEvent.Download> downloads = new ArrayList<>();
    private List<String> httpRequests = new ArrayList<>();
    private String exploit;
    private Set<String> techniques = new LinkedHashSet<>();
    private Set<KillChainStage> stages = new LinkedHashSet<>();
    private Severity severity = Severity.LOW;
    private String sensorType;
    private Provenance provenance = Provenance.SENSOR;
    private String datasetId;

    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    public String getHoneypotId() { return honeypotId; }
    public void setHoneypotId(String honeypotId) { this.honeypotId = honeypotId; }
    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }
    public String getCountry() { return country; }
    public void setCountry(String country) { this.country = country; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public String getAsn() { return asn; }
    public void setAsn(String asn) { this.asn = asn; }
    public String getService() { return service; }
    public void setService(String service) { this.service = service; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public Integer getPort() { return port; }
    public void setPort(Integer port) { this.port = port; }
    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
    public Double getDurationSec() { return durationSec; }
    public void setDurationSec(Double durationSec) { this.durationSec = durationSec; }
    public int getLoginAttempts() { return loginAttempts; }
    public void setLoginAttempts(int loginAttempts) { this.loginAttempts = loginAttempts; }
    public boolean isLoginSuccess() { return loginSuccess; }
    public void setLoginSuccess(boolean loginSuccess) { this.loginSuccess = loginSuccess; }
    public List<String> getCredentials() { return credentials; }
    public void setCredentials(List<String> credentials) { this.credentials = credentials; }
    public List<String> getCommands() { return commands; }
    public void setCommands(List<String> commands) { this.commands = commands; }
    public List<RawEvent.Download> getDownloads() { return downloads; }
    public void setDownloads(List<RawEvent.Download> downloads) { this.downloads = downloads; }
    public List<String> getHttpRequests() { return httpRequests; }
    public void setHttpRequests(List<String> httpRequests) { this.httpRequests = httpRequests; }
    public String getExploit() { return exploit; }
    public void setExploit(String exploit) { this.exploit = exploit; }
    public Set<String> getTechniques() { return techniques; }
    public void setTechniques(Set<String> techniques) { this.techniques = techniques; }
    public Set<KillChainStage> getStages() { return stages; }
    public void setStages(Set<KillChainStage> stages) { this.stages = stages; }
    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }
    public String getSensorType() { return sensorType; }
    public void setSensorType(String sensorType) { this.sensorType = sensorType; }
    public Provenance getProvenance() { return provenance; }
    public void setProvenance(Provenance provenance) { this.provenance = provenance; }
    public String getDatasetId() { return datasetId; }
    public void setDatasetId(String datasetId) { this.datasetId = datasetId; }
}
