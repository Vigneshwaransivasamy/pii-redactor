pub fn luhn(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter(|c| c.is_ascii_digit()).filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 { return false; }
    let mut sum = 0u32; let mut alt = false;
    for &d in digits.iter().rev() {
        let mut d = d; if alt { d *= 2; if d > 9 { d -= 9; } } sum += d; alt = !alt;
    }
    sum % 10 == 0
}

pub fn iban_mod97(s: &str) -> bool {
    let s: String = s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_uppercase();
    if s.len() < 15 || s.len() > 34 { return false; }
    let (head, tail) = s.split_at(4);
    let rearranged = format!("{}{}", tail, head);
    let mut rem = 0u32;
    for c in rearranged.chars() {
        let v = if c.is_ascii_digit() { c.to_digit(10).unwrap() } else { (c as u32) - ('A' as u32) + 10 };
        for d in v.to_string().chars() { rem = (rem * 10 + d.to_digit(10).unwrap()) % 97; }
    }
    rem == 1
}

pub fn ipv4_octets(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit()) && p.parse::<u32>().map(|n| n <= 255).unwrap_or(false))
}

pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut counts = std::collections::BTreeMap::new();
    for c in s.chars() { *counts.entry(c).or_insert(0u32) += 1; }
    let len = s.chars().count() as f64;
    -counts.values().map(|&c| { let p = c as f64 / len; p * p.log2() }).sum::<f64>()
}

pub fn ssn_valid(s: &str) -> bool {
    let d: Vec<char> = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.len() != 9 { return false; }
    let area: u32 = d[0..3].iter().collect::<String>().parse().unwrap();
    let group: u32 = d[3..5].iter().collect::<String>().parse().unwrap();
    let serial: u32 = d[5..9].iter().collect::<String>().parse().unwrap();
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}
