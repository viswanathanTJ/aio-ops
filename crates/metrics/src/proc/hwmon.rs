//! `/sys/class/hwmon/*/temp*_input` (millidegrees Celsius).

use super::ProcRoot;

#[derive(Debug, Clone, PartialEq)]
pub struct Temp {
    /// Lower-case `<chip>_<label or tempN>`, safe inside a series key.
    pub sensor: String,
    pub celsius: f32,
}

pub fn read(root: &ProcRoot) -> Vec<Temp> {
    let base = root.path("sys/class/hwmon");
    let Ok(dirs) = std::fs::read_dir(&base) else {
        return Vec::new();
    };
    let mut dirs: Vec<_> = dirs.flatten().map(|d| d.path()).collect();
    dirs.sort();
    let mut out = Vec::new();
    for dir in dirs {
        let chip = std::fs::read_to_string(dir.join("name")).unwrap_or_default();
        let chip = chip.trim();
        let Ok(files) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut inputs: Vec<String> = files
            .flatten()
            .filter_map(|f| f.file_name().into_string().ok())
            .filter(|n| n.starts_with("temp") && n.ends_with("_input"))
            .collect();
        inputs.sort();
        for input in inputs {
            let Ok(raw) = std::fs::read_to_string(dir.join(&input)) else {
                continue;
            };
            let Ok(milli) = raw.trim().parse::<i64>() else {
                continue;
            };
            let stem = input.trim_end_matches("_input");
            let label = std::fs::read_to_string(dir.join(format!("{stem}_label")))
                .map(|l| l.trim().to_string())
                .ok()
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| stem.to_string());
            out.push(Temp {
                sensor: sanitize(&format!("{chip}_{label}")),
                celsius: milli as f32 / 1000.0,
            });
        }
    }
    out
}

fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}
