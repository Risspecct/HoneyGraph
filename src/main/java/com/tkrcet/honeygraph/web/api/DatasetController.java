package com.tkrcet.honeygraph.web.api;

import com.fasterxml.jackson.databind.JsonNode;
import com.tkrcet.honeygraph.dataset.Dataset;
import com.tkrcet.honeygraph.dataset.DatasetService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.io.IOException;
import java.security.Principal;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

@RestController
@RequestMapping("/api/v1")
@Tag(name = "Datasets and jobs", description = "Cowrie JSONL imports and background processing")
public class DatasetController {

    private final DatasetService datasets;

    public DatasetController(DatasetService datasets) {
        this.datasets = datasets;
    }

    @PostMapping(value = "/datasets/import", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Operation(summary = "Upload a Cowrie JSONL file (optionally .gz); it is processed in the background")
    public JsonNode importDataset(@RequestPart("file") MultipartFile file, Principal user) throws IOException {
        return datasets.view(datasets.importUpload(file, user == null ? "unknown" : user.getName()));
    }

    @GetMapping("/datasets")
    @Operation(summary = "Import history, newest first, each with its processing job")
    public List<Map<String, Object>> list() {
        return datasets.datasets().stream().map(this::view).toList();
    }

    @GetMapping("/datasets/{id}")
    @Operation(summary = "One dataset with its processing statistics and errors")
    public Map<String, Object> get(@PathVariable String id) {
        return view(datasets.dataset(id).orElseThrow(() -> new NoSuchElementException("Unknown dataset " + id)));
    }

    private Map<String, Object> view(Dataset d) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", d.id());
        m.put("fileName", d.fileName());
        m.put("sizeBytes", d.sizeBytes());
        m.put("sha256", d.sha256());
        m.put("uploadedAt", d.uploadedAt());
        m.put("uploadedBy", d.uploadedBy());
        m.put("provenance", "IMPORTED");
        m.put("job", datasets.job(d.jobId()).map(datasets::view).orElse(null));
        return m;
    }

    @GetMapping("/jobs")
    @Operation(summary = "Processing jobs, newest first")
    public List<JsonNode> jobs() {
        return datasets.jobs().stream().map(datasets::view).toList();
    }

    @GetMapping("/jobs/{id}")
    @Operation(summary = "Status, stage, progress, statistics and errors of a job")
    public JsonNode job(@PathVariable String id) {
        return datasets.view(datasets.job(id).orElseThrow(() -> new NoSuchElementException("Unknown job " + id)));
    }

    @PostMapping("/jobs/{id}/retry")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @Operation(summary = "Run a failed job again")
    public JsonNode retry(@PathVariable String id) {
        return datasets.view(datasets.retry(id));
    }
}
