package com.arun.securityanalyzer.controller;

import com.arun.securityanalyzer.service.SecurityScanService;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api")
public class ScanController {

    private final SecurityScanService securityScanService;

    public ScanController(SecurityScanService securityScanService) {
        this.securityScanService = securityScanService;
    }

    @GetMapping("/scan")
    public Map<String, Object> scan(@RequestParam String url) {
        return securityScanService.scanWebsite(url);
    }
}