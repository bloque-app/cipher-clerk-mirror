//! Currency names: ISO 4217 fiat, a few built-in crypto symbols, or a
//! raw `u32` ledger id.

/// Parse a currency from either an ISO 4217 name, a built-in crypto
/// symbol, or a raw u32 ledger id. Used by clap's `value_parser` so
/// `--currency USD`, `--currency USDC`, and `--currency 840` all
/// work.
///
/// The built-in registry covers a handful of common assets; any
/// currency not listed is still addressable by its raw u32 id.
/// Namespaces:
///
/// - `0..=999`: ISO 4217 fiat (840 = USD, 978 = EUR, …).
/// - `200_000..=200_999`: USD-pegged / stablecoin namespace
///   (`200_840` = USDC, …).
/// - `201_000..=201_999`: native-crypto namespace (`201_000` = BTC, …).
/// - everything else: bring-your-own.
pub fn parse_currency(s: &str) -> std::result::Result<u32, String> {
    if let Ok(n) = s.parse::<u32>() {
        return Ok(n);
    }
    let upper = s.to_ascii_uppercase();
    match upper.as_str() {
        // ISO 4217 fiat
        "USD" => Ok(840),
        "EUR" => Ok(978),
        "GBP" => Ok(826),
        "JPY" => Ok(392),
        "CHF" => Ok(756),
        "CAD" => Ok(124),
        // Stablecoins (200_xxx — pegged to a fiat where the lower
        // three digits match the ISO 4217 of the peg currency).
        "USDC" => Ok(200_840),
        "USDT" => Ok(200_841),
        "DAI" => Ok(200_842),
        "PYUSD" => Ok(200_843),
        "EUROC" => Ok(200_978),
        // Native crypto (201_xxx)
        "BTC" => Ok(201_000),
        "ETH" => Ok(201_001),
        "SOL" => Ok(201_002),
        "ADA" => Ok(201_003),
        "DOT" => Ok(201_004),
        "WETH" => Ok(201_005),
        _ => Err(format!(
            "unknown currency `{s}` — try a fiat (USD/EUR/GBP/JPY/CHF/CAD), \
             a built-in crypto (USDC/USDT/DAI/PYUSD/EUROC/BTC/ETH/SOL/ADA/DOT/WETH), \
             or a u32 ledger id"
        )),
    }
}

/// User-facing label for a currency: the registered symbol if known,
/// otherwise the raw ledger id as a string. Use this everywhere a
/// currency appears in CLI output.
pub fn currency_display(currency: u32) -> String {
    currency_label(currency)
        .map(String::from)
        .unwrap_or_else(|| currency.to_string())
}

/// Inverse of [`parse_currency`] — returns a human label for a known
/// ledger id, or `None` if it's not in the built-in registry.
pub fn currency_label(currency: u32) -> Option<&'static str> {
    Some(match currency {
        // ISO 4217 fiat (mirrors `Iso4217::from_ledger_id`).
        840 => "USD",
        978 => "EUR",
        826 => "GBP",
        392 => "JPY",
        756 => "CHF",
        124 => "CAD",
        // Stablecoins (200_xxx).
        200_840 => "USDC",
        200_841 => "USDT",
        200_842 => "DAI",
        200_843 => "PYUSD",
        200_978 => "EUROC",
        // Native crypto (201_xxx).
        201_000 => "BTC",
        201_001 => "ETH",
        201_002 => "SOL",
        201_003 => "ADA",
        201_004 => "DOT",
        201_005 => "WETH",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fiat_round_trips() {
        for sym in ["USD", "EUR", "GBP", "JPY", "CHF", "CAD"] {
            let id = parse_currency(sym).unwrap();
            assert_eq!(currency_label(id), Some(sym));
        }
    }

    #[test]
    fn crypto_round_trips() {
        for sym in [
            "USDC", "USDT", "DAI", "PYUSD", "EUROC", "BTC", "ETH", "SOL", "ADA", "DOT", "WETH",
        ] {
            let id = parse_currency(sym).unwrap();
            assert_eq!(currency_label(id), Some(sym));
        }
    }

    #[test]
    fn case_insensitive() {
        assert_eq!(
            parse_currency("usdc").unwrap(),
            parse_currency("USDC").unwrap()
        );
        assert_eq!(
            parse_currency("Btc").unwrap(),
            parse_currency("BTC").unwrap()
        );
    }

    #[test]
    fn raw_u32_passthrough() {
        assert_eq!(parse_currency("840").unwrap(), 840);
        assert_eq!(parse_currency("999999").unwrap(), 999_999);
    }

    #[test]
    fn unknown_label_rejected() {
        assert!(parse_currency("XYZ").is_err());
        assert!(parse_currency("not_a_currency").is_err());
    }

    #[test]
    fn unregistered_id_has_no_label() {
        assert_eq!(currency_label(999_999), None);
    }
}
