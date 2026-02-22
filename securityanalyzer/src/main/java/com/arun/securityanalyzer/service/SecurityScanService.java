package com.arun.securityanalyzer.service;

import org.springframework.stereotype.Service;

import javax.net.ssl.HttpsURLConnection;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.cert.Certificate;
import java.util.HashMap;
import java.util.Map;

@Service
public class SecurityScanService {

    public Map<String, Object> scanWebsite(String websiteUrl) {
        Map<String, Object> result = new HashMap<>();

        int riskScore = 0;
        StringBuilder suggestions = new StringBuilder();

        try {
            if (!websiteUrl.startsWith("http")) {
                websiteUrl = "https://" + websiteUrl;
            }

            URL url = new URL(websiteUrl);
            HttpURLConnection connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("GET");
            connection.connect();

            // Check HTTPS
            if (websiteUrl.startsWith("https")) {
                result.put("https", "Enabled ✅");
            } else {
                result.put("https", "Not Secure ❌");
                riskScore += 30;
                suggestions.append("Enable HTTPS with valid SSL certificate.\n");
            }

            // Check Security Headers
            String hsts = connection.getHeaderField("Strict-Transport-Security");
            String csp = connection.getHeaderField("Content-Security-Policy");

            if (hsts == null) {
                riskScore += 15;
                suggestions.append("Add Strict-Transport-Security header.\n");
            }

            if (csp == null) {
                riskScore += 15;
                suggestions.append("Add Content-Security-Policy header.\n");
            }

            result.put("hsts", hsts != null ? "Present ✅" : "Missing ❌");
            result.put("csp", csp != null ? "Present ✅" : "Missing ❌");

            // Server Info Disclosure
            String server = connection.getHeaderField("Server");
            if (server != null && server.matches(".*\\d.*")) {
                riskScore += 10;
                suggestions.append("Hide server version information.\n");
            }

            result.put("server", server != null ? server : "Not Disclosed");

        } catch (IOException e) {
            result.put("error", "Unable to connect to website.");
            riskScore += 40;
        }

        result.put("riskScore", riskScore);
        result.put("suggestions", suggestions.toString());

        return result;
    }
}