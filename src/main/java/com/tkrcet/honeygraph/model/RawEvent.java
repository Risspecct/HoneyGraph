package com.tkrcet.honeygraph.model;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.tkrcet.honeygraph.correlation.model.Provenance;
import jakarta.validation.constraints.NotBlank;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Sensor-agnostic attack record submitted by a honeypot sensor (or produced by a format adapter,
 * e.g. for Cowrie). One record describes one attacker session against one honeypot.
 */
public class RawEvent {

    @NotBlank
    private String sensorId;
    private String sensorType;
    private Instant timestamp;

    @NotBlank
    private String srcIp;
    private Integer srcPort;
    private Integer dstPort;
    private String protocol;

    private String country;
    private String countryCode;
    private String city;
    private Double lat;
    private Double lon;
    private String asn;
    private String asnOrg;

    private List<Login> logins = new ArrayList<>();
    private List<String> commands = new ArrayList<>();
    private List<Download> downloads = new ArrayList<>();
    private List<String> httpRequests = new ArrayList<>();
    private String exploit;
    private String clientVersion;
    private Double durationSec;
    private String hassh;

    // set by the platform, never accepted from a client
    @JsonIgnore
    private Provenance provenance = Provenance.SENSOR;
    @JsonIgnore
    private String datasetId;
    @JsonIgnore
    private List<String> protectedCredentials = new ArrayList<>();

    public record Login(String username, String password, boolean success) {
        @Override
        public String toString() {
            return "Login[" + username + ", success=" + success + "]";
        }
    }

    public record Download(String url, String sha256, String filename, Long size) {
    }

    public String getHassh() { return hassh; }
    public void setHassh(String hassh) { this.hassh = hassh; }
    @JsonIgnore
    public Provenance getProvenance() { return provenance; }
    @JsonIgnore
    public void setProvenance(Provenance provenance) { this.provenance = provenance; }
    @JsonIgnore
    public String getDatasetId() { return datasetId; }
    @JsonIgnore
    public void setDatasetId(String datasetId) { this.datasetId = datasetId; }
    /** Already fingerprinted "username / pw#..." values of an imported session. */
    @JsonIgnore
    public List<String> getProtectedCredentials() { return protectedCredentials; }
    @JsonIgnore
    public void setProtectedCredentials(List<String> values) { this.protectedCredentials = values; }
    public String getSensorId() { return sensorId; }
    public void setSensorId(String sensorId) { this.sensorId = sensorId; }
    public String getSensorType() { return sensorType; }
    public void setSensorType(String sensorType) { this.sensorType = sensorType; }
    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }
    public String getSrcIp() { return srcIp; }
    public void setSrcIp(String srcIp) { this.srcIp = srcIp; }
    public Integer getSrcPort() { return srcPort; }
    public void setSrcPort(Integer srcPort) { this.srcPort = srcPort; }
    public Integer getDstPort() { return dstPort; }
    public void setDstPort(Integer dstPort) { this.dstPort = dstPort; }
    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }
    public String getCountry() { return country; }
    public void setCountry(String country) { this.country = country; }
    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }
    public String getCity() { return city; }
    public void setCity(String city) { this.city = city; }
    public Double getLat() { return lat; }
    public void setLat(Double lat) { this.lat = lat; }
    public Double getLon() { return lon; }
    public void setLon(Double lon) { this.lon = lon; }
    public String getAsn() { return asn; }
    public void setAsn(String asn) { this.asn = asn; }
    public String getAsnOrg() { return asnOrg; }
    public void setAsnOrg(String asnOrg) { this.asnOrg = asnOrg; }
    public List<Login> getLogins() { return logins; }
    public void setLogins(List<Login> logins) { this.logins = logins == null ? new ArrayList<>() : logins; }
    public List<String> getCommands() { return commands; }
    public void setCommands(List<String> commands) { this.commands = commands == null ? new ArrayList<>() : commands; }
    public List<Download> getDownloads() { return downloads; }
    public void setDownloads(List<Download> downloads) { this.downloads = downloads == null ? new ArrayList<>() : downloads; }
    public List<String> getHttpRequests() { return httpRequests; }
    public void setHttpRequests(List<String> httpRequests) { this.httpRequests = httpRequests == null ? new ArrayList<>() : httpRequests; }
    public String getExploit() { return exploit; }
    public void setExploit(String exploit) { this.exploit = exploit; }
    public String getClientVersion() { return clientVersion; }
    public void setClientVersion(String clientVersion) { this.clientVersion = clientVersion; }
    public Double getDurationSec() { return durationSec; }
    public void setDurationSec(Double durationSec) { this.durationSec = durationSec; }
}
