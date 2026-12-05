//! Jäsennetty suomenkielinen testiraportti sekä JSON-serialisointi (ilman ulkoisia riippuvuuksia).

use crate::gate::GateCheckItem;

/// Yksittäisen tarkistusaskeleen tulos murtumakohdan sisällä.
#[derive(Debug, Clone)]
pub struct CheckDetail {
    pub name: String,
    pub passed: bool,
    pub observation: String,
}

/// Murtumakohdan (1–5) ajotulos.
#[derive(Debug, Clone)]
pub struct BreakpointResult {
    pub id: u8,
    pub title: &'static str,
    pub passed: bool,
    pub checks: Vec<CheckDetail>,
    pub duration_us: f64,
}

/// Suorituskyky- ja soak-mittarit.
#[derive(Debug, Clone)]
pub struct SoakMetrics {
    pub iterations: usize,
    pub total_ms: f64,
    pub mean_us: f64,
    pub median_us: f64,
    pub p95_us: f64,
    pub min_us: f64,
    pub max_us: f64,
    pub anomalies: usize,
}

/// Vakioaikaisuuden Welch t -tilastomittaus (tyhjiöpolku vs. normaali polku).
#[derive(Debug, Clone)]
pub struct WelchTimingMetrics {
    pub samples_per_class: usize,
    pub mean_vacuum_ns: f64,
    pub mean_normal_ns: f64,
    pub t_statistic: f64,
    pub constant_time_ok: bool,
}

/// Kokonaisvaltainen verifiointiraportti.
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub profile_title: String,
    pub blinding_enabled: bool,
    pub groups_run: Vec<u8>,
    pub gate_checks: Vec<GateCheckItem>,
    pub breakpoints: Vec<BreakpointResult>,
    pub soak: SoakMetrics,
    pub welch: WelchTimingMetrics,
    pub total_tests: usize,
    pub passed_tests: usize,
    pub failed_tests: usize,
    pub total_duration_ms: f64,
}

impl VerificationReport {
    /// Muodostaa jäsennetyn suomenkielisen raportin terminaaliin.
    pub fn to_finnish_text(&self) -> String {
        let mut out = String::new();
        out.push_str("========================================================================\n");
        out.push_str("  RSA-2048 FIXED-PATH & VERIFICATION ENGINE — TESTIRAPORTTI\n");
        out.push_str("========================================================================\n");
        out.push_str(&format!("Profiili:         {}\n", self.profile_title));
        out.push_str(&format!(
            "RSA-sokaistus:    {}\n",
            if self.blinding_enabled { "Päällä (c*r^e mod n)" } else { "Pois" }
        ));
        out.push_str(&format!(
            "Ajetut ryhmät:    {:?}\n",
            self.groups_run
        ));
        out.push_str(&format!(
            "Läpäistyt testit: {} / {} (Hylätyt: {})\n",
            self.passed_tests, self.total_tests, self.failed_tests
        ));
        out.push_str(&format!(
            "Kokonaiskesto:    {:.3} ms\n\n",
            self.total_duration_ms
        ));

        out.push_str("[ KEHÄ–PARAMETRI-KYTKENTÄPORTTI ]\n");
        for item in &self.gate_checks {
            let status = if item.passed { "LÄPÄISTY" } else { "VIRHE" };
            out.push_str(&format!("  [{}] {} — {}\n", status, item.label, item.detail));
        }

        out.push_str("\n[ MURTUMAKOHTAKOHTAINEN ERITTELY (1–5) ]\n");
        for bp in &self.breakpoints {
            let status = if bp.passed { "LÄPÄISTY" } else { "HYLÄTTY" };
            out.push_str(&format!(
                "\n  {}. {} [{}] ({:.2} us)\n",
                bp.id, bp.title, status, bp.duration_us
            ));
            for chk in &bp.checks {
                let mark = if chk.passed { "+" } else { "!" };
                out.push_str(&format!("     ({}) {}: {}\n", mark, chk.name, chk.observation));
            }
        }

        out.push_str("\n[ SUORITUSKYKY- JA TOISTOMITTARIT (SOAK) ]\n");
        out.push_str(&format!("  Iteraatiot:       {}\n", self.soak.iterations));
        out.push_str(&format!("  Kokonaisaika:     {:.3} ms\n", self.soak.total_ms));
        out.push_str(&format!("  Keskiarvo:        {:.2} us / suoritus\n", self.soak.mean_us));
        out.push_str(&format!("  Mediaani:         {:.2} us / suoritus\n", self.soak.median_us));
        out.push_str(&format!("  P95-persentiili:  {:.2} us / suoritus\n", self.soak.p95_us));
        out.push_str(&format!(
            "  Min / Max:        {:.2} us / {:.2} us\n",
            self.soak.min_us, self.soak.max_us
        ));
        out.push_str(&format!("  Kehäpoikkeamat:   {}\n", self.soak.anomalies));

        out.push_str("\n[ VAKIOAIKAISUUDEN WELCH T-TESTI (sub_mod_p_ct) ]\n");
        out.push_str(&format!("  Näytteet/luokka:  {}\n", self.welch.samples_per_class));
        out.push_str(&format!("  Keskiarvo (tyhj): {:.2} ns\n", self.welch.mean_vacuum_ns));
        out.push_str(&format!("  Keskiarvo (norm): {:.2} ns\n", self.welch.mean_normal_ns));
        out.push_str(&format!(
            "  Welch t-arvo:     {:.3} (raja |t| < 4.5 -> {})\n",
            self.welch.t_statistic,
            if self.welch.constant_time_ok { "VAKIOAIKAINEN" } else { "POIKKEAMA" }
        ));
        out.push_str("========================================================================\n");
        out
    }

    /// Muodostaa validin JSON-raportin ilman ulkoisia riippuvuuksia.
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"profile\": \"{}\",\n", escape_json(&self.profile_title)));
        s.push_str(&format!("  \"blindingEnabled\": {},\n", self.blinding_enabled));
        s.push_str(&format!("  \"groupsRun\": {:?},\n", self.groups_run));
        s.push_str(&format!("  \"totalTests\": {},\n", self.total_tests));
        s.push_str(&format!("  \"passedTests\": {},\n", self.passed_tests));
        s.push_str(&format!("  \"failedTests\": {},\n", self.failed_tests));
        s.push_str(&format!("  \"totalDurationMs\": {:.4},\n", self.total_duration_ms));

        s.push_str("  \"gateChecks\": [\n");
        for (idx, g) in self.gate_checks.iter().enumerate() {
            let comma = if idx + 1 < self.gate_checks.len() { "," } else { "" };
            s.push_str(&format!(
                "    {{\"id\": \"{}\", \"label\": \"{}\", \"passed\": {}, \"detail\": \"{}\"}}{}\n",
                escape_json(g.id),
                escape_json(g.label),
                g.passed,
                escape_json(&g.detail),
                comma
            ));
        }
        s.push_str("  ],\n");

        s.push_str("  \"breakpoints\": [\n");
        for (idx, bp) in self.breakpoints.iter().enumerate() {
            let comma = if idx + 1 < self.breakpoints.len() { "," } else { "" };
            s.push_str("    {\n");
            s.push_str(&format!("      \"id\": {},\n", bp.id));
            s.push_str(&format!("      \"title\": \"{}\",\n", escape_json(bp.title)));
            s.push_str(&format!("      \"passed\": {},\n", bp.passed));
            s.push_str(&format!("      \"durationUs\": {:.3},\n", bp.duration_us));
            s.push_str("      \"checks\": [\n");
            for (cidx, c) in bp.checks.iter().enumerate() {
                let ccomma = if cidx + 1 < bp.checks.len() { "," } else { "" };
                s.push_str(&format!(
                    "        {{\"name\": \"{}\", \"passed\": {}, \"observation\": \"{}\"}}{}\n",
                    escape_json(&c.name),
                    c.passed,
                    escape_json(&c.observation),
                    ccomma
                ));
            }
            s.push_str("      ]\n");
            s.push_str(&format!("    }}{}\n", comma));
        }
        s.push_str("  ],\n");

        s.push_str("  \"soak\": {\n");
        s.push_str(&format!("    \"iterations\": {},\n", self.soak.iterations));
        s.push_str(&format!("    \"totalMs\": {:.4},\n", self.soak.total_ms));
        s.push_str(&format!("    \"meanUs\": {:.3},\n", self.soak.mean_us));
        s.push_str(&format!("    \"medianUs\": {:.3},\n", self.soak.median_us));
        s.push_str(&format!("    \"p95Us\": {:.3},\n", self.soak.p95_us));
        s.push_str(&format!("    \"minUs\": {:.3},\n", self.soak.min_us));
        s.push_str(&format!("    \"maxUs\": {:.3},\n", self.soak.max_us));
        s.push_str(&format!("    \"anomalies\": {}\n", self.soak.anomalies));
        s.push_str("  },\n");

        s.push_str("  \"welchTiming\": {\n");
        s.push_str(&format!("    \"samplesPerClass\": {},\n", self.welch.samples_per_class));
        s.push_str(&format!("    \"meanVacuumNs\": {:.3},\n", self.welch.mean_vacuum_ns));
        s.push_str(&format!("    \"meanNormalNs\": {:.3},\n", self.welch.mean_normal_ns));
        s.push_str(&format!("    \"tStatistic\": {:.4},\n", self.welch.t_statistic));
        s.push_str(&format!("    \"constantTimeOk\": {}\n", self.welch.constant_time_ok));
        s.push_str("  }\n");
        s.push_str("}\n");
        s
    }
}

fn escape_json(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}
