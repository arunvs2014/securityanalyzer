document.getElementById("url").addEventListener("change", function() {

    let website = this.value;

    fetch("/api/scan?url=" + website)
        .then(response => response.json())
        .then(data => {

            let resultText = `
                HTTPS: ${data.https} <br>
                HSTS: ${data.hsts} <br>
                CSP: ${data.csp} <br>
                Server: ${data.server} <br>
                Risk Score: ${data.riskScore}% <br>
                <b>Suggestions:</b><br> ${data.suggestions.replace(/\n/g, "<br>")}
            `;

            document.getElementById("urlResult").innerHTML = resultText;

        });
});