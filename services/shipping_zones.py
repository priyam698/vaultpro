"""
Standardized ISO-3166 Country & Region Registry + Shipping Eligibility/Quote Engine.
Single Source of Truth shared by backend validation, shipping profile CRUD,
public checkout dropdowns, and server-side order pricing.
"""

import json
from typing import Any, Dict, List, Optional, Tuple

SUPPORTED_SHIPPING_CURRENCIES: Dict[str, dict] = {
    "INR": {"code": "INR", "symbol": "₹", "label": "INR (₹ — Indian Rupee)"},
    "USD": {"code": "USD", "symbol": "$", "label": "USD ($ — US Dollar)"},
    "EUR": {"code": "EUR", "symbol": "€", "label": "EUR (€ — Euro)"},
    "GBP": {"code": "GBP", "symbol": "£", "label": "GBP (£ — British Pound)"},
}

CURRENCY_SYMBOLS: Dict[str, str] = {
    "INR": "₹",
    "USD": "$",
    "EUR": "€",
    "GBP": "£",
    "RUB": "₽",
    "AED": "AED ",
    "JPY": "¥",
    "CAD": "C$",
    "AUD": "A$",
    "NZD": "NZ$",
    "SGD": "S$",
    "HKD": "HK$",
    "CHF": "CHF ",
    "CNY": "¥",
    "KRW": "₩",
    "MXN": "MX$",
    "BRL": "R$",
    "ZAR": "R",
    "TRY": "₺",
    "SAR": "SAR ",
    "QAR": "QAR ",
    "KWD": "KWD ",
    "BHD": "BHD ",
    "OMR": "OMR ",
    "ILS": "₪",
    "PHP": "₱",
    "THB": "฿",
    "TWD": "NT$",
    "MYR": "RM ",
    "IDR": "Rp ",
    "VND": "₫",
    "PKR": "Rs ",
    "BDT": "৳",
    "LKR": "LKR ",
    "NPR": "NPR ",
    "PLN": "PLN ",
    "SEK": "SEK ",
    "NOK": "NOK ",
    "DKK": "DKK ",
    "CZK": "CZK ",
    "HUF": "HUF ",
    "RON": "RON ",
    "BGN": "BGN ",
    "UAH": "₴",
    "EGP": "E£",
    "NGN": "₦",
    "KES": "KSh ",
    "ARS": "ARS ",
    "CLP": "CLP ",
    "COP": "COP ",
}

# Approximate fallback units per 1 USD (used only when live/cached FX map lacks a local currency)
FALLBACK_RATES_PER_USD: Dict[str, float] = {
    "USD": 1.0,
    "INR": 84.5,
    "EUR": 0.92,
    "GBP": 0.79,
    "RUB": 92.0,
    "AED": 3.6725,
    "JPY": 154.0,
    "CAD": 1.38,
    "AUD": 1.52,
    "NZD": 1.66,
    "SGD": 1.34,
    "HKD": 7.78,
    "CHF": 0.88,
    "CNY": 7.12,
    "KRW": 1370.0,
    "MXN": 19.9,
    "BRL": 5.65,
    "ZAR": 18.2,
    "TRY": 34.0,
    "SAR": 3.75,
    "QAR": 3.64,
    "KWD": 0.307,
    "BHD": 0.376,
    "OMR": 0.385,
    "ILS": 3.7,
    "PHP": 57.5,
    "THB": 34.5,
    "TWD": 32.2,
    "MYR": 4.42,
    "IDR": 15600.0,
    "VND": 25000.0,
    "PKR": 278.0,
    "BDT": 119.0,
    "LKR": 295.0,
    "NPR": 135.0,
    "PLN": 4.0,
    "SEK": 10.6,
    "NOK": 10.9,
    "DKK": 6.86,
    "CZK": 23.3,
    "HUF": 370.0,
    "RON": 4.58,
    "BGN": 1.8,
    "UAH": 41.2,
    "EGP": 48.5,
    "NGN": 1600.0,
    "KES": 129.0,
    "ARS": 980.0,
    "CLP": 940.0,
    "COP": 4200.0,
}

# ISO-3166-1 alpha-2 -> default local currency code (defaults to 'USD' if unmapped)
DEFAULT_CURRENCY_BY_COUNTRY: Dict[str, str] = {
    "IN": "INR",
    "US": "USD",
    "GB": "GBP",
    "RU": "RUB",
    "AE": "AED",
    "JP": "JPY",
    "CA": "CAD",
    "AU": "AUD",
    "NZ": "NZD",
    "SG": "SGD",
    "HK": "HKD",
    "CH": "CHF",
    "LI": "CHF",
    "CN": "CNY",
    "KR": "KRW",
    "MX": "MXN",
    "BR": "BRL",
    "ZA": "ZAR",
    "TR": "TRY",
    "SA": "SAR",
    "QA": "QAR",
    "KW": "KWD",
    "BH": "BHD",
    "OM": "OMR",
    "IL": "ILS",
    "PH": "PHP",
    "TH": "THB",
    "TW": "TWD",
    "MY": "MYR",
    "ID": "IDR",
    "VN": "VND",
    "PK": "PKR",
    "BD": "BDT",
    "LK": "LKR",
    "NP": "NPR",
    "PL": "PLN",
    "SE": "SEK",
    "NO": "NOK",
    "DK": "DKK",
    "CZ": "CZK",
    "HU": "HUF",
    "RO": "RON",
    "BG": "BGN",
    "UA": "UAH",
    "EG": "EGP",
    "NG": "NGN",
    "KE": "KES",
    "AR": "ARS",
    "CL": "CLP",
    "CO": "COP",
    # Eurozone countries
    "AD": "EUR", "AT": "EUR", "BE": "EUR", "CY": "EUR", "DE": "EUR",
    "EE": "EUR", "ES": "EUR", "FI": "EUR", "FR": "EUR", "GR": "EUR",
    "HR": "EUR", "IE": "EUR", "IT": "EUR", "LT": "EUR", "LU": "EUR",
    "LV": "EUR", "MC": "EUR", "ME": "EUR", "MT": "EUR", "NL": "EUR",
    "PT": "EUR", "SI": "EUR", "SK": "EUR", "SM": "EUR", "VA": "EUR",
}

EU_27_CODES: Tuple[str, ...] = (
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI",
    "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU",
    "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
)

NORTH_AMERICA_CODES: Tuple[str, ...] = ("US", "CA", "MX")

GCC_CODES: Tuple[str, ...] = ("AE", "SA", "QA", "KW", "BH", "OM")

REGION_PRESETS: Dict[str, dict] = {
    "WORLDWIDE": {
        "code": "WORLDWIDE",
        "label": "Worldwide (All Countries)",
        "is_worldwide": True,
        "country_codes": [],
    },
    "EU": {
        "code": "EU",
        "label": "European Union (27)",
        "is_worldwide": False,
        "country_codes": list(EU_27_CODES),
    },
    "NORTH_AMERICA": {
        "code": "NORTH_AMERICA",
        "label": "North America (US, CA, MX)",
        "is_worldwide": False,
        "country_codes": list(NORTH_AMERICA_CODES),
    },
    "GCC": {
        "code": "GCC",
        "label": "UAE / GCC",
        "is_worldwide": False,
        "country_codes": list(GCC_CODES),
    },
}

# Standard ISO-3166-1 alpha-2 country list (code, display name)
ISO_COUNTRIES: List[Dict[str, str]] = [
    {"code": "AF", "name": "Afghanistan"},
    {"code": "AL", "name": "Albania"},
    {"code": "DZ", "name": "Algeria"},
    {"code": "AD", "name": "Andorra"},
    {"code": "AO", "name": "Angola"},
    {"code": "AG", "name": "Antigua and Barbuda"},
    {"code": "AR", "name": "Argentina"},
    {"code": "AM", "name": "Armenia"},
    {"code": "AU", "name": "Australia"},
    {"code": "AT", "name": "Austria"},
    {"code": "AZ", "name": "Azerbaijan"},
    {"code": "BS", "name": "Bahamas"},
    {"code": "BH", "name": "Bahrain"},
    {"code": "BD", "name": "Bangladesh"},
    {"code": "BB", "name": "Barbados"},
    {"code": "BY", "name": "Belarus"},
    {"code": "BE", "name": "Belgium"},
    {"code": "BZ", "name": "Belize"},
    {"code": "BJ", "name": "Benin"},
    {"code": "BT", "name": "Bhutan"},
    {"code": "BO", "name": "Bolivia"},
    {"code": "BA", "name": "Bosnia and Herzegovina"},
    {"code": "BW", "name": "Botswana"},
    {"code": "BR", "name": "Brazil"},
    {"code": "BN", "name": "Brunei"},
    {"code": "BG", "name": "Bulgaria"},
    {"code": "BF", "name": "Burkina Faso"},
    {"code": "BI", "name": "Burundi"},
    {"code": "CV", "name": "Cabo Verde"},
    {"code": "KH", "name": "Cambodia"},
    {"code": "CM", "name": "Cameroon"},
    {"code": "CA", "name": "Canada"},
    {"code": "CF", "name": "Central African Republic"},
    {"code": "TD", "name": "Chad"},
    {"code": "CL", "name": "Chile"},
    {"code": "CN", "name": "China"},
    {"code": "CO", "name": "Colombia"},
    {"code": "KM", "name": "Comoros"},
    {"code": "CG", "name": "Congo"},
    {"code": "CD", "name": "Congo (DRC)"},
    {"code": "CR", "name": "Costa Rica"},
    {"code": "CI", "name": "Côte d'Ivoire"},
    {"code": "HR", "name": "Croatia"},
    {"code": "CU", "name": "Cuba"},
    {"code": "CY", "name": "Cyprus"},
    {"code": "CZ", "name": "Czechia"},
    {"code": "DK", "name": "Denmark"},
    {"code": "DJ", "name": "Djibouti"},
    {"code": "DM", "name": "Dominica"},
    {"code": "DO", "name": "Dominican Republic"},
    {"code": "EC", "name": "Ecuador"},
    {"code": "EG", "name": "Egypt"},
    {"code": "SV", "name": "El Salvador"},
    {"code": "GQ", "name": "Equatorial Guinea"},
    {"code": "ER", "name": "Eritrea"},
    {"code": "EE", "name": "Estonia"},
    {"code": "SZ", "name": "Eswatini"},
    {"code": "ET", "name": "Ethiopia"},
    {"code": "FJ", "name": "Fiji"},
    {"code": "FI", "name": "Finland"},
    {"code": "FR", "name": "France"},
    {"code": "GA", "name": "Gabon"},
    {"code": "GM", "name": "Gambia"},
    {"code": "GE", "name": "Georgia"},
    {"code": "DE", "name": "Germany"},
    {"code": "GH", "name": "Ghana"},
    {"code": "GR", "name": "Greece"},
    {"code": "GD", "name": "Grenada"},
    {"code": "GT", "name": "Guatemala"},
    {"code": "GN", "name": "Guinea"},
    {"code": "GW", "name": "Guinea-Bissau"},
    {"code": "GY", "name": "Guyana"},
    {"code": "HT", "name": "Haiti"},
    {"code": "HN", "name": "Honduras"},
    {"code": "HK", "name": "Hong Kong"},
    {"code": "HU", "name": "Hungary"},
    {"code": "IS", "name": "Iceland"},
    {"code": "IN", "name": "India"},
    {"code": "ID", "name": "Indonesia"},
    {"code": "IR", "name": "Iran"},
    {"code": "IQ", "name": "Iraq"},
    {"code": "IE", "name": "Ireland"},
    {"code": "IL", "name": "Israel"},
    {"code": "IT", "name": "Italy"},
    {"code": "JM", "name": "Jamaica"},
    {"code": "JP", "name": "Japan"},
    {"code": "JO", "name": "Jordan"},
    {"code": "KZ", "name": "Kazakhstan"},
    {"code": "KE", "name": "Kenya"},
    {"code": "KI", "name": "Kiribati"},
    {"code": "KW", "name": "Kuwait"},
    {"code": "KG", "name": "Kyrgyzstan"},
    {"code": "LA", "name": "Laos"},
    {"code": "LV", "name": "Latvia"},
    {"code": "LB", "name": "Lebanon"},
    {"code": "LS", "name": "Lesotho"},
    {"code": "LR", "name": "Liberia"},
    {"code": "LY", "name": "Libya"},
    {"code": "LI", "name": "Liechtenstein"},
    {"code": "LT", "name": "Lithuania"},
    {"code": "LU", "name": "Luxembourg"},
    {"code": "MO", "name": "Macao"},
    {"code": "MG", "name": "Madagascar"},
    {"code": "MW", "name": "Malawi"},
    {"code": "MY", "name": "Malaysia"},
    {"code": "MV", "name": "Maldives"},
    {"code": "ML", "name": "Mali"},
    {"code": "MT", "name": "Malta"},
    {"code": "MH", "name": "Marshall Islands"},
    {"code": "MR", "name": "Mauritania"},
    {"code": "MU", "name": "Mauritius"},
    {"code": "MX", "name": "Mexico"},
    {"code": "FM", "name": "Micronesia"},
    {"code": "MD", "name": "Moldova"},
    {"code": "MC", "name": "Monaco"},
    {"code": "MN", "name": "Mongolia"},
    {"code": "ME", "name": "Montenegro"},
    {"code": "MA", "name": "Morocco"},
    {"code": "MZ", "name": "Mozambique"},
    {"code": "MM", "name": "Myanmar"},
    {"code": "NA", "name": "Namibia"},
    {"code": "NR", "name": "Nauru"},
    {"code": "NP", "name": "Nepal"},
    {"code": "NL", "name": "Netherlands"},
    {"code": "NZ", "name": "New Zealand"},
    {"code": "NI", "name": "Nicaragua"},
    {"code": "NE", "name": "Niger"},
    {"code": "NG", "name": "Nigeria"},
    {"code": "KP", "name": "North Korea"},
    {"code": "MK", "name": "North Macedonia"},
    {"code": "NO", "name": "Norway"},
    {"code": "OM", "name": "Oman"},
    {"code": "PK", "name": "Pakistan"},
    {"code": "PW", "name": "Palau"},
    {"code": "PS", "name": "Palestine"},
    {"code": "PA", "name": "Panama"},
    {"code": "PG", "name": "Papua New Guinea"},
    {"code": "PY", "name": "Paraguay"},
    {"code": "PE", "name": "Peru"},
    {"code": "PH", "name": "Philippines"},
    {"code": "PL", "name": "Poland"},
    {"code": "PT", "name": "Portugal"},
    {"code": "QA", "name": "Qatar"},
    {"code": "RO", "name": "Romania"},
    {"code": "RU", "name": "Russia"},
    {"code": "RW", "name": "Rwanda"},
    {"code": "KN", "name": "Saint Kitts and Nevis"},
    {"code": "LC", "name": "Saint Lucia"},
    {"code": "VC", "name": "Saint Vincent and the Grenadines"},
    {"code": "WS", "name": "Samoa"},
    {"code": "SM", "name": "San Marino"},
    {"code": "ST", "name": "Sao Tome and Principe"},
    {"code": "SA", "name": "Saudi Arabia"},
    {"code": "SN", "name": "Senegal"},
    {"code": "RS", "name": "Serbia"},
    {"code": "SC", "name": "Seychelles"},
    {"code": "SL", "name": "Sierra Leone"},
    {"code": "SG", "name": "Singapore"},
    {"code": "SK", "name": "Slovakia"},
    {"code": "SI", "name": "Slovenia"},
    {"code": "SB", "name": "Solomon Islands"},
    {"code": "SO", "name": "Somalia"},
    {"code": "ZA", "name": "South Africa"},
    {"code": "KR", "name": "South Korea"},
    {"code": "SS", "name": "South Sudan"},
    {"code": "ES", "name": "Spain"},
    {"code": "LK", "name": "Sri Lanka"},
    {"code": "SD", "name": "Sudan"},
    {"code": "SR", "name": "Suriname"},
    {"code": "SE", "name": "Sweden"},
    {"code": "CH", "name": "Switzerland"},
    {"code": "SY", "name": "Syria"},
    {"code": "TW", "name": "Taiwan"},
    {"code": "TJ", "name": "Tajikistan"},
    {"code": "TZ", "name": "Tanzania"},
    {"code": "TH", "name": "Thailand"},
    {"code": "TL", "name": "Timor-Leste"},
    {"code": "TG", "name": "Togo"},
    {"code": "TO", "name": "Tonga"},
    {"code": "TT", "name": "Trinidad and Tobago"},
    {"code": "TN", "name": "Tunisia"},
    {"code": "TR", "name": "Turkey"},
    {"code": "TM", "name": "Turkmenistan"},
    {"code": "TV", "name": "Tuvalu"},
    {"code": "UG", "name": "Uganda"},
    {"code": "UA", "name": "Ukraine"},
    {"code": "AE", "name": "United Arab Emirates"},
    {"code": "GB", "name": "United Kingdom"},
    {"code": "US", "name": "United States"},
    {"code": "UY", "name": "Uruguay"},
    {"code": "UZ", "name": "Uzbekistan"},
    {"code": "VU", "name": "Vanuatu"},
    {"code": "VA", "name": "Vatican City"},
    {"code": "VE", "name": "Venezuela"},
    {"code": "VN", "name": "Vietnam"},
    {"code": "YE", "name": "Yemen"},
    {"code": "ZM", "name": "Zambia"},
    {"code": "ZW", "name": "Zimbabwe"},
]

COUNTRY_NAME_BY_CODE: Dict[str, str] = {c["code"]: c["name"] for c in ISO_COUNTRIES}
for _c in ISO_COUNTRIES:
    _c["default_currency"] = DEFAULT_CURRENCY_BY_COUNTRY.get(_c["code"], "USD")
_CODE_BY_LOWER_NAME: Dict[str, str] = {c["name"].lower(): c["code"] for c in ISO_COUNTRIES}
_COMMON_ALIASES: Dict[str, str] = {
    "uk": "GB",
    "u.k.": "GB",
    "great britain": "GB",
    "england": "GB",
    "britain": "GB",
    "usa": "US",
    "u.s.": "US",
    "u.s.a.": "US",
    "united states of america": "US",
    "america": "US",
    "uae": "AE",
    "u.a.e.": "AE",
    "emirates": "AE",
    "bharat": "IN",
    "czech republic": "CZ",
    "turkiye": "TR",
    "türkiye": "TR",
    "ivory coast": "CI",
    "south korea": "KR",
    "republic of korea": "KR",
    "viet nam": "VN",
    "russia": "RU",
    "russian federation": "RU",
    "swaziland": "SZ",
    "cape verde": "CV",
    "east timor": "TL",
    "holland": "NL",
    "the netherlands": "NL",
}


def resolve_country_code(raw: Any) -> str:
    """Normalizes an ISO-2 code or free-text country name into canonical ISO-3166-1 alpha-2, or ''."""
    s = str(raw or "").strip()
    if not s:
        return ""
    up = s.upper()
    if up in COUNTRY_NAME_BY_CODE:
        return up
    low = s.lower()
    if low in _COMMON_ALIASES:
        return _COMMON_ALIASES[low]
    if low in _CODE_BY_LOWER_NAME:
        return _CODE_BY_LOWER_NAME[low]
    return ""


def get_country_name(code: Any) -> str:
    cc = resolve_country_code(code)
    return COUNTRY_NAME_BY_CODE.get(cc, str(code or "").strip())


def parse_json_list(raw: Any) -> List[Any]:
    if isinstance(raw, list):
        return raw
    if not raw:
        return []
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, list) else []
    except Exception:
        return []


def normalize_country_codes(raw_values: Any, is_worldwide_flag: bool = False) -> Tuple[bool, List[str]]:
    """
    Normalizes legacy strings ('Worldwide', 'EU', 'India', 'US, UK') or ISO-2 arrays
    into (is_worldwide, deduplicated_sorted_iso2_codes).
    """
    is_ww = bool(is_worldwide_flag)
    codes: List[str] = []
    seen = set()

    if isinstance(raw_values, str):
        stripped = raw_values.strip()
        if stripped.startswith("["):
            items = parse_json_list(stripped)
        else:
            items = [x.strip() for x in stripped.split(",") if x.strip()]
    else:
        items = parse_json_list(raw_values)

    for entry in items:
        s = str(entry or "").strip()
        if not s:
            continue
        low = s.lower()
        if low in ("worldwide", "all", "all countries", "global", "*", "everywhere"):
            is_ww = True
            continue
        if low in ("eu", "european union", "european union (27)", "eu27", "eu-27"):
            for cc in EU_27_CODES:
                if cc not in seen:
                    seen.add(cc)
                    codes.append(cc)
            continue
        if low in ("gcc", "uae / gcc", "uae/gcc", "gulf"):
            for cc in GCC_CODES:
                if cc not in seen:
                    seen.add(cc)
                    codes.append(cc)
            continue
        if low in ("north_america", "north america", "na"):
            for cc in NORTH_AMERICA_CODES:
                if cc not in seen:
                    seen.add(cc)
                    codes.append(cc)
            continue
        cc = resolve_country_code(s)
        if cc and cc not in seen:
            seen.add(cc)
            codes.append(cc)

    if is_ww:
        return True, []
    return False, codes


def get_country_default_currency(code: Any) -> str:
    """Returns default ISO currency code for a country (defaults to 'USD')."""
    cc = resolve_country_code(code)
    return DEFAULT_CURRENCY_BY_COUNTRY.get(cc, "USD")


def normalize_shipping_currency(raw: Any, fallback: str = "USD") -> str:
    c = str(raw or fallback or "USD").strip().upper()
    if c in SUPPORTED_SHIPPING_CURRENCIES or c in CURRENCY_SYMBOLS:
        return c
    fb = str(fallback or "USD").strip().upper()
    return fb if (fb in SUPPORTED_SHIPPING_CURRENCIES or fb in CURRENCY_SYMBOLS) else "USD"


def get_currency_symbol(currency: Any) -> str:
    c = normalize_shipping_currency(currency)
    if c in SUPPORTED_SHIPPING_CURRENCIES:
        return SUPPORTED_SHIPPING_CURRENCIES[c]["symbol"]
    return CURRENCY_SYMBOLS.get(c, f"{c} ")


def _convert_amount(amount: float, from_curr: str, to_curr: str, rates_per_usd: Dict[str, float]) -> float:
    fc = str(from_curr or "USD").strip().upper()
    tc = str(to_curr or "USD").strip().upper()
    if fc == tc:
        return round(float(amount), 2)
    r_from = float((rates_per_usd or {}).get(fc) or 0.0)
    r_to = float((rates_per_usd or {}).get(tc) or 0.0)
    if r_from <= 0.0:
        r_from = float(FALLBACK_RATES_PER_USD.get(fc) or 1.0)
    if r_to <= 0.0:
        r_to = float(FALLBACK_RATES_PER_USD.get(tc) or 1.0)
    usd_val = float(amount) / r_from
    return round(usd_val * r_to, 2)


def normalize_profile_record(row: dict) -> dict:
    """Produces normalized shipping profile fields supporting legacy DB rows seamlessly."""
    raw_codes = row.get("country_codes_json")
    raw_legacy = row.get("countries_json")
    is_ww_col = bool(row.get("is_worldwide", False))
    src_vals = raw_codes if (raw_codes not in (None, "", "[]")) else raw_legacy
    is_ww, iso_codes = normalize_country_codes(src_vals, is_worldwide_flag=is_ww_col)
    if not is_ww and not iso_codes and raw_legacy not in (None, "", "[]"):
        is_ww, iso_codes = normalize_country_codes(raw_legacy, is_worldwide_flag=is_ww_col)
    curr = normalize_shipping_currency(row.get("currency") or "USD")
    display_countries = ["Worldwide"] if is_ww else [COUNTRY_NAME_BY_CODE.get(c, c) for c in iso_codes]
    product_ids = [str(p).strip() for p in parse_json_list(row.get("product_ids_json")) if str(p).strip()]
    return {
        "id": row.get("id"),
        "name": str(row.get("name") or ""),
        "is_general": bool(row.get("is_general", False)),
        "is_worldwide": is_ww,
        "needs_domestic_country": bool(is_ww or not iso_codes),
        "country_codes": iso_codes,
        "countries": display_countries,
        "currency": curr,
        "currency_symbol": get_currency_symbol(curr),
        "base_rate": round(float(row.get("base_rate") or 0.0), 2),
        "additional_item_rate": round(float(row.get("additional_item_rate") or 0.0), 2),
        "free_shipping_threshold": round(float(row.get("free_shipping_threshold") or 0.0), 2),
        "estimated_delivery": str(row.get("estimated_delivery") or "5-7 business days"),
        "customs_note": str(row.get("customs_note") or "").strip(),
        "product_ids": product_ids,
        "created_at": str(row.get("created_at") or "")[:19],
    }


def compute_shipping_quote(
    raw_profiles: List[dict],
    product_ids: List[str],
    country_code: Any,
    quantity: int,
    item_subtotal: float,
    checkout_currency: str,
    rates_per_usd: Dict[str, float],
    *,
    local_pickup_enabled: bool = False,
    fulfillment_mode: str = "shipping",
    merchant_country_code: Optional[str] = None,
) -> dict:
    """
    Pure single-source-of-truth shipping eligibility & FX fee calculator.
    Strict Domestic-Only Gate when merchant_country_code is supplied (even if ''):
      - Local Pickup (when enabled) returns shipping_fee = 0.
      - Missing merchant store_country_code blocks physical checkout.
      - buyer_country_code != merchant_country_code blocks physical checkout.
      - Priority order for matching domestic profile:
          1. Product-specific profile matching merchant_country_code
          2. Store-wide (is_general) profile matching merchant_country_code
          3. Any domestic profile matching merchant_country_code
    """
    chk_curr = str(checkout_currency or "USD").strip().upper()
    qty = max(1, int(quantity or 1))
    sub_amt = max(0.0, float(item_subtotal or 0.0))
    pids = [str(p).strip() for p in (product_ids or []) if str(p).strip()]
    pid_set = set(pids)
    mode = str(fulfillment_mode or "shipping").strip().lower()

    if mode == "local_pickup" and local_pickup_enabled:
        return {
            "eligible": True,
            "is_physical": True,
            "fulfillment_mode": "local_pickup",
            "profile_name": "Local Pickup",
            "shipping_fee": 0.0,
            "currency": chk_curr,
            "estimated_delivery": "Coordinate pickup with merchant",
            "customs_note": "",
            "free_shipping_applied": True,
            "country_code": resolve_country_code(country_code),
            "merchant_country_code": resolve_country_code(merchant_country_code) if merchant_country_code else "",
            "merchant_country_name": get_country_name(merchant_country_code) if merchant_country_code else "",
        }

    profiles = [normalize_profile_record(dict(r)) for r in (raw_profiles or []) if r]
    cc = resolve_country_code(country_code)

    # Strict global merchant-home-country gate (IN->IN, US->US, RU->RU, DE->DE, etc.)
    if merchant_country_code is not None:
        store_cc = resolve_country_code(merchant_country_code)
        if not store_cc:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": "This merchant has not configured their Store Home Country for physical orders yet.",
                "merchant_country_code": "",
                "merchant_country_name": "",
                "allowed_countries": [],
                "is_worldwide": False,
                "country_code": cc,
            }
        store_name = COUNTRY_NAME_BY_CODE.get(store_cc, store_cc)
        allowed_home = [{"code": store_cc, "name": store_name}]
        if not cc:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": "Please select a valid delivery country.",
                "merchant_country_code": store_cc,
                "merchant_country_name": store_name,
                "allowed_countries": allowed_home,
                "is_worldwide": False,
                "country_code": "",
            }
        if cc != store_cc:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": f"This merchant currently delivers physical products only within {store_name}.",
                "merchant_country_code": store_cc,
                "merchant_country_name": store_name,
                "allowed_countries": allowed_home,
                "is_worldwide": False,
                "country_code": cc,
            }
        domestic_profiles = [
            p for p in profiles
            if (not p["is_worldwide"]) and (store_cc in (p.get("country_codes") or []))
        ]
        if not domestic_profiles:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": f"This merchant has not configured a domestic shipping profile for {store_name} yet.",
                "merchant_country_code": store_cc,
                "merchant_country_name": store_name,
                "allowed_countries": allowed_home,
                "is_worldwide": False,
                "country_code": cc,
            }
        allowed_set = allowed_home
        allowed_names_str = store_name
    else:
        store_cc = ""
        store_name = ""
        # Legacy fallback when merchant_country_code isn't supplied: collect explicit non-worldwide ISO-2 countries
        domestic_profiles = [p for p in profiles if (not p["is_worldwide"]) and p["country_codes"]]
        allowed_set = []
        seen_c = set()
        for p in domestic_profiles:
            for cc_item in p["country_codes"]:
                if cc_item not in seen_c:
                    seen_c.add(cc_item)
                    allowed_set.append({"code": cc_item, "name": COUNTRY_NAME_BY_CODE.get(cc_item, cc_item)})
        allowed_set.sort(key=lambda x: x["name"])
        allowed_names_str = ", ".join(x["name"] for x in allowed_set)

        if not cc:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": "Please select a valid delivery country.",
                "allowed_countries": allowed_set,
                "is_worldwide": False,
                "country_code": "",
            }
        if not domestic_profiles:
            return {
                "eligible": False,
                "is_physical": True,
                "reason": "This merchant has not configured a domestic shipping country for physical orders yet.",
                "allowed_countries": [],
                "is_worldwide": False,
                "country_code": cc,
            }

    country_name = COUNTRY_NAME_BY_CODE.get(cc, cc)

    def _matches_product(p: dict) -> bool:
        return (not p["is_general"]) and bool(pid_set.intersection(set(p["product_ids"])))

    # Strict domestic exact-country priority (legacy 'Worldwide' ignored)
    matched = None
    for p in domestic_profiles:
        if _matches_product(p) and cc in p["country_codes"]:
            matched = p
            break
    if not matched:
        for p in domestic_profiles:
            if p["is_general"] and cc in p["country_codes"]:
                matched = p
                break
    if not matched:
        for p in domestic_profiles:
            if cc in p["country_codes"]:
                matched = p
                break

    if not matched:
        return {
            "eligible": False,
            "is_physical": True,
            "reason": f"This merchant currently delivers physical products only within {allowed_names_str}.",
            "merchant_country_code": store_cc,
            "merchant_country_name": store_name,
            "allowed_countries": allowed_set,
            "is_worldwide": False,
            "country_code": cc,
        }

    p_curr = matched["currency"]
    raw_fee_in_profile = float(matched["base_rate"]) + float(matched["additional_item_rate"]) * max(0, qty - 1)
    free_thresh = float(matched["free_shipping_threshold"] or 0.0)
    free_applied = False
    subtotal_in_profile = _convert_amount(sub_amt, chk_curr, p_curr, rates_per_usd)
    if free_thresh > 0.0 and subtotal_in_profile >= free_thresh:
        final_fee_in_profile = 0.0
        free_applied = True
    else:
        final_fee_in_profile = round(max(0.0, raw_fee_in_profile), 2)

    final_fee_checkout = 0.0 if free_applied else _convert_amount(final_fee_in_profile, p_curr, chk_curr, rates_per_usd)
    return {
        "eligible": True,
        "is_physical": True,
        "fulfillment_mode": "shipping",
        "profile_id": matched["id"],
        "profile_name": matched["name"],
        "profile_currency": p_curr,
        "profile_currency_symbol": get_currency_symbol(p_curr),
        "profile_fee": final_fee_in_profile,
        "shipping_fee": round(final_fee_checkout, 2),
        "currency": chk_curr,
        "estimated_delivery": matched["estimated_delivery"],
        "customs_note": matched["customs_note"],
        "free_shipping_applied": free_applied,
        "free_shipping_threshold": free_thresh,
        "is_worldwide": False,
        "country_code": cc,
        "country_name": country_name,
        "merchant_country_code": store_cc or cc,
        "merchant_country_name": store_name or country_name,
    }


def get_shipping_registry_payload() -> dict:
    return {
        "countries": ISO_COUNTRIES,
        "regions": REGION_PRESETS,
        "currencies": list(SUPPORTED_SHIPPING_CURRENCIES.values()),
        "currency_symbols": CURRENCY_SYMBOLS,
    }
