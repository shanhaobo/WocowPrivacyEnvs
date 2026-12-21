use std::collections::HashMap;
use std::sync::OnceLock;

/// ISO-2 to Windows GEOID, from EnumSystemGeoID / GetGeoInfoW (GEO_ISO2).
pub const WINDOWS_GEO_IDS: &[(&str, i64)] = &[
    ("AD", 8), ("AE", 224), ("AF", 3), ("AG", 2), ("AI", 300), ("AL", 6), ("AM", 7), ("AO", 9),
    ("AQ", 301), ("AR", 11), ("AS", 10), ("AT", 14), ("AU", 12), ("AW", 302), ("AX", 10028789),
    ("AZ", 5), ("BA", 25), ("BB", 18), ("BD", 23), ("BE", 21), ("BF", 245), ("BG", 35), ("BH", 17),
    ("BI", 38), ("BJ", 28), ("BL", 161832015), ("BM", 20), ("BN", 37), ("BO", 26),
    ("BQ", 161832258), ("BR", 32), ("BS", 22), ("BT", 34), ("BV", 306), ("BW", 19), ("BY", 29),
    ("BZ", 24), ("CA", 39), ("CC", 311), ("CD", 44), ("CF", 55), ("CG", 43), ("CH", 223),
    ("CI", 119), ("CK", 312), ("CL", 46), ("CM", 49), ("CN", 45), ("CO", 51), ("CR", 54),
    ("CU", 56), ("CV", 57), ("CW", 273), ("CX", 309), ("CY", 59), ("CZ", 75), ("DE", 94),
    ("DJ", 62), ("DK", 61), ("DM", 63), ("DO", 65), ("DZ", 4), ("EC", 66), ("EE", 70), ("EG", 67),
    ("ER", 71), ("ES", 217), ("ET", 73), ("FI", 77), ("FJ", 78), ("FK", 315), ("FM", 80),
    ("FO", 81), ("FR", 84), ("GA", 87), ("GB", 242), ("GD", 91), ("GE", 88), ("GF", 317),
    ("GG", 324), ("GH", 89), ("GI", 90), ("GL", 93), ("GM", 86), ("GN", 100), ("GP", 321),
    ("GQ", 69), ("GR", 98), ("GS", 342), ("GT", 99), ("GU", 322), ("GW", 196), ("GY", 101),
    ("HK", 104), ("HM", 325), ("HN", 106), ("HR", 108), ("HT", 103), ("HU", 109), ("ID", 111),
    ("IE", 68), ("IL", 117), ("IM", 15126), ("IN", 113), ("IO", 114), ("IQ", 121), ("IR", 116),
    ("IS", 110), ("IT", 118), ("JE", 328), ("JM", 124), ("JO", 126), ("JP", 122), ("KE", 129),
    ("KG", 130), ("KH", 40), ("KI", 133), ("KM", 50), ("KN", 207), ("KP", 131), ("KR", 134),
    ("KW", 136), ("KY", 307), ("KZ", 137), ("LA", 138), ("LB", 139), ("LC", 218), ("LI", 145),
    ("LK", 42), ("LR", 142), ("LS", 146), ("LT", 141), ("LU", 147), ("LV", 140), ("LY", 148),
    ("MA", 159), ("MC", 158), ("MD", 152), ("ME", 270), ("MF", 31706), ("MG", 149), ("MH", 199),
    ("MK", 19618), ("ML", 157), ("MM", 27), ("MN", 154), ("MO", 151), ("MP", 337), ("MQ", 330),
    ("MR", 162), ("MS", 332), ("MT", 163), ("MU", 160), ("MV", 165), ("MW", 156), ("MX", 166),
    ("MY", 167), ("MZ", 168), ("NA", 254), ("NC", 334), ("NE", 173), ("NF", 336), ("NG", 175),
    ("NI", 182), ("NL", 176), ("NO", 177), ("NP", 178), ("NR", 180), ("NU", 335), ("NZ", 183),
    ("OM", 164), ("PA", 192), ("PE", 187), ("PF", 318), ("PG", 194), ("PH", 201), ("PK", 190),
    ("PL", 191), ("PM", 206), ("PN", 339), ("PR", 202), ("PS", 184), ("PT", 193), ("PW", 195),
    ("PY", 185), ("QA", 197), ("RE", 198), ("RO", 200), ("RS", 271), ("RU", 203), ("RW", 204),
    ("SA", 205), ("SB", 30), ("SC", 208), ("SD", 219), ("SE", 221), ("SG", 215), ("SH", 343),
    ("SI", 212), ("SJ", 220), ("SK", 143), ("SL", 213), ("SM", 214), ("SN", 210), ("SO", 216),
    ("SR", 181), ("SS", 276), ("ST", 233), ("SV", 72), ("SX", 30967), ("SY", 222), ("SZ", 260),
    ("TC", 349), ("TD", 41), ("TF", 319), ("TG", 232), ("TH", 227), ("TJ", 228), ("TK", 347),
    ("TL", 7299303), ("TM", 238), ("TN", 234), ("TO", 231), ("TR", 235), ("TT", 225), ("TV", 236),
    ("TW", 237), ("TZ", 239), ("UA", 241), ("UG", 240), ("UM", 161832256), ("US", 244), ("UY", 246),
    ("UZ", 247), ("VA", 253), ("VC", 248), ("VE", 249), ("VG", 351), ("VI", 252), ("VN", 251),
    ("VU", 174), ("WF", 352), ("WS", 259), ("XK", 9914689), ("YE", 261), ("YT", 331), ("ZA", 209),
    ("ZM", 263), ("ZW", 264),
];

pub fn geo_id_for_country(country_code: &str) -> Option<i64> {
    let code = country_code.trim().to_ascii_uppercase();
    static MAP: OnceLock<HashMap<&'static str, i64>> = OnceLock::new();
    let map = MAP.get_or_init(|| WINDOWS_GEO_IDS.iter().copied().collect());
    map.get(code.as_str()).copied()
}

pub fn country_for_geo_id(geo_id: i64) -> Option<&'static str> {
    static MAP: OnceLock<HashMap<i64, &'static str>> = OnceLock::new();
    let map = MAP.get_or_init(|| WINDOWS_GEO_IDS.iter().map(|&(c, id)| (id, c)).collect());
    map.get(&geo_id).copied()
}

/// Windows TimeZoneInfo -> (primary IANA, region overrides, IANA aliases)
const ZONES: &[(&str, &str, &[(&str, &str)], &[&str])] = &[
    ("AUS Central Standard Time", "Australia/Darwin", &[], &[]),
    ("AUS Eastern Standard Time", "Australia/Sydney", &[], &["Australia/Melbourne"]),
    ("Afghanistan Standard Time", "Asia/Kabul", &[], &[]),
    ("Alaskan Standard Time", "America/Anchorage", &[], &[
        "America/Juneau", "America/Metlakatla", "America/Nome", "America/Sitka", "America/Yakutat",
    ]),
    ("Alberta Standard Time", "America/Edmonton", &[], &["America/Inuvik"]),
    ("Aleutian Standard Time", "America/Adak", &[], &[]),
    ("Altai Standard Time", "Asia/Barnaul", &[], &[]),
    ("Arab Standard Time", "Asia/Riyadh", &[
        ("BH", "Asia/Bahrain"), ("KW", "Asia/Kuwait"), ("QA", "Asia/Qatar"), ("YE", "Asia/Aden"),
    ], &[]),
    ("Arabian Standard Time", "Asia/Dubai", &[("OM", "Asia/Muscat")], &[]),
    ("Arabic Standard Time", "Asia/Baghdad", &[], &[]),
    ("Argentina Standard Time", "America/Buenos_Aires", &[], &[
        "America/Argentina/La_Rioja", "America/Argentina/Rio_Gallegos", "America/Argentina/Salta",
        "America/Argentina/San_Juan", "America/Argentina/San_Luis", "America/Argentina/Tucuman",
        "America/Argentina/Ushuaia", "America/Catamarca", "America/Cordoba", "America/Jujuy",
        "America/Mendoza", "America/Argentina/Buenos_Aires", "America/Argentina/Catamarca",
        "America/Argentina/Cordoba", "America/Argentina/Jujuy", "America/Argentina/Mendoza",
    ]),
    ("Astrakhan Standard Time", "Europe/Astrakhan", &[], &["Europe/Ulyanovsk"]),
    ("Atlantic Standard Time", "America/Halifax", &[
        ("BM", "Atlantic/Bermuda"), ("GL", "America/Thule"),
    ], &["America/Glace_Bay", "America/Goose_Bay", "America/Moncton"]),
    ("Aus Central W. Standard Time", "Australia/Eucla", &[], &[]),
    ("Azerbaijan Standard Time", "Asia/Baku", &[], &[]),
    ("Azores Standard Time", "Atlantic/Azores", &[("GL", "America/Scoresbysund")], &[]),
    ("Bahia Standard Time", "America/Bahia", &[], &[]),
    ("Bangladesh Standard Time", "Asia/Dhaka", &[("BT", "Asia/Thimphu")], &["Asia/Dacca"]),
    ("Belarus Standard Time", "Europe/Minsk", &[], &[]),
    ("Bougainville Standard Time", "Pacific/Bougainville", &[], &[]),
    ("British Columbia Standard Time", "America/Vancouver", &[], &[]),
    ("Canada Central Standard Time", "America/Regina", &[], &["America/Swift_Current"]),
    ("Cape Verde Standard Time", "Atlantic/Cape_Verde", &[], &[]),
    ("Caucasus Standard Time", "Asia/Yerevan", &[], &[]),
    ("Cen. Australia Standard Time", "Australia/Adelaide", &[], &["Australia/Broken_Hill"]),
    ("Central America Standard Time", "America/Guatemala", &[
        ("BZ", "America/Belize"), ("CR", "America/Costa_Rica"), ("EC", "Pacific/Galapagos"),
        ("HN", "America/Tegucigalpa"), ("NI", "America/Managua"), ("SV", "America/El_Salvador"),
    ], &[]),
    ("Central Asia Standard Time", "Asia/Bishkek", &[
        ("AQ", "Antarctica/Vostok"), ("CN", "Asia/Urumqi"), ("IO", "Indian/Chagos"),
    ], &[]),
    ("Central Brazilian Standard Time", "America/Cuiaba", &[], &["America/Campo_Grande"]),
    ("Central Europe Standard Time", "Europe/Budapest", &[
        ("AL", "Europe/Tirane"), ("CZ", "Europe/Prague"), ("ME", "Europe/Podgorica"),
        ("RS", "Europe/Belgrade"), ("SI", "Europe/Ljubljana"), ("SK", "Europe/Bratislava"),
    ], &[]),
    ("Central European Standard Time", "Europe/Warsaw", &[
        ("BA", "Europe/Sarajevo"), ("HR", "Europe/Zagreb"), ("MK", "Europe/Skopje"),
    ], &[]),
    ("Central Pacific Standard Time", "Pacific/Guadalcanal", &[
        ("AQ", "Antarctica/Casey"), ("FM", "Pacific/Ponape"), ("NC", "Pacific/Noumea"),
        ("VU", "Pacific/Efate"),
    ], &["Pacific/Kosrae", "Pacific/Pohnpei"]),
    ("Central Standard Time", "America/Chicago", &[
        ("CA", "America/Rankin_Inlet"), ("MX", "America/Matamoros"),
    ], &[
        "America/Indiana/Knox", "America/Indiana/Tell_City", "America/Menominee",
        "America/North_Dakota/Beulah", "America/North_Dakota/Center",
        "America/North_Dakota/New_Salem", "America/Resolute", "America/Ojinaga", "US/Central",
    ]),
    ("Central Standard Time (Mexico)", "America/Mexico_City", &[], &[
        "America/Bahia_Banderas", "America/Merida", "America/Monterrey", "America/Chihuahua",
    ]),
    ("Chatham Islands Standard Time", "Pacific/Chatham", &[], &[]),
    ("China Standard Time", "Asia/Shanghai", &[
        ("HK", "Asia/Hong_Kong"), ("MO", "Asia/Macau"),
    ], &["Hongkong", "PRC", "Asia/Chongqing", "Asia/Harbin", "Asia/Macao"]),
    ("Cuba Standard Time", "America/Havana", &[], &[]),
    ("Dateline Standard Time", "Etc/GMT+12", &[], &[]),
    ("E. Africa Standard Time", "Africa/Nairobi", &[
        ("AQ", "Antarctica/Syowa"), ("DJ", "Africa/Djibouti"), ("ER", "Africa/Asmera"),
        ("ET", "Africa/Addis_Ababa"), ("KM", "Indian/Comoro"), ("MG", "Indian/Antananarivo"),
        ("SO", "Africa/Mogadishu"), ("TZ", "Africa/Dar_es_Salaam"), ("UG", "Africa/Kampala"),
        ("YT", "Indian/Mayotte"),
    ], &["Africa/Asmara"]),
    ("E. Australia Standard Time", "Australia/Brisbane", &[], &["Australia/Lindeman"]),
    ("E. Europe Standard Time", "Europe/Chisinau", &[], &[]),
    ("E. South America Standard Time", "America/Sao_Paulo", &[], &[]),
    ("Easter Island Standard Time", "Pacific/Easter", &[], &[]),
    ("Eastern Standard Time", "America/New_York", &[
        ("BS", "America/Nassau"), ("CA", "America/Toronto"),
    ], &[
        "US/Eastern", "America/Detroit", "America/Indiana/Petersburg",
        "America/Indiana/Vincennes", "America/Indiana/Winamac", "America/Iqaluit",
        "America/Kentucky/Monticello", "America/Louisville", "America/Kentucky/Louisville",
        "America/Montreal",
    ]),
    ("Eastern Standard Time (Mexico)", "America/Cancun", &[], &[]),
    ("Egypt Standard Time", "Africa/Cairo", &[], &[]),
    ("Ekaterinburg Standard Time", "Asia/Yekaterinburg", &[], &[]),
    ("FLE Standard Time", "Europe/Kyiv", &[
        ("AX", "Europe/Mariehamn"), ("BG", "Europe/Sofia"), ("EE", "Europe/Tallinn"),
        ("FI", "Europe/Helsinki"), ("LT", "Europe/Vilnius"), ("LV", "Europe/Riga"),
    ], &["Europe/Kiev"]),
    ("Fiji Standard Time", "Pacific/Fiji", &[], &[]),
    ("GMT Standard Time", "Europe/London", &[
        ("ES", "Atlantic/Canary"), ("FO", "Atlantic/Faeroe"), ("GG", "Europe/Guernsey"),
        ("IE", "Europe/Dublin"), ("IM", "Europe/Isle_of_Man"), ("JE", "Europe/Jersey"),
        ("PT", "Europe/Lisbon"),
    ], &["Atlantic/Madeira", "GB", "Atlantic/Faroe"]),
    ("GTB Standard Time", "Europe/Bucharest", &[
        ("CY", "Asia/Nicosia"), ("GR", "Europe/Athens"),
    ], &["Asia/Famagusta", "Europe/Nicosia"]),
    ("Georgian Standard Time", "Asia/Tbilisi", &[], &[]),
    ("Greenland Standard Time", "America/Nuuk", &[], &["America/Godthab"]),
    ("Greenwich Standard Time", "Atlantic/Reykjavik", &[
        ("BF", "Africa/Ouagadougou"), ("CI", "Africa/Abidjan"), ("GH", "Africa/Accra"),
        ("GL", "America/Danmarkshavn"), ("GM", "Africa/Banjul"), ("GN", "Africa/Conakry"),
        ("GW", "Africa/Bissau"), ("LR", "Africa/Monrovia"), ("ML", "Africa/Bamako"),
        ("MR", "Africa/Nouakchott"), ("SH", "Atlantic/St_Helena"), ("SL", "Africa/Freetown"),
        ("SN", "Africa/Dakar"), ("TG", "Africa/Lome"),
    ], &[]),
    ("Haiti Standard Time", "America/Port-au-Prince", &[], &[]),
    ("Hawaiian Standard Time", "Pacific/Honolulu", &[
        ("CK", "Pacific/Rarotonga"), ("PF", "Pacific/Tahiti"),
    ], &["US/Hawaii"]),
    ("India Standard Time", "Asia/Kolkata", &[], &["Asia/Calcutta"]),
    ("Iran Standard Time", "Asia/Tehran", &[], &[]),
    ("Israel Standard Time", "Asia/Jerusalem", &[], &["Asia/Tel_Aviv"]),
    ("Jordan Standard Time", "Asia/Amman", &[], &[]),
    ("Kaliningrad Standard Time", "Europe/Kaliningrad", &[], &[]),
    ("Korea Standard Time", "Asia/Seoul", &[], &["ROK"]),
    ("Libya Standard Time", "Africa/Tripoli", &[], &[]),
    ("Line Islands Standard Time", "Pacific/Kiritimati", &[], &[]),
    ("Lord Howe Standard Time", "Australia/Lord_Howe", &[], &[]),
    ("Magadan Standard Time", "Asia/Magadan", &[], &[]),
    ("Magallanes Standard Time", "America/Punta_Arenas", &[], &["America/Coyhaique"]),
    ("Manitoba Standard Time", "America/Winnipeg", &[], &[]),
    ("Marquesas Standard Time", "Pacific/Marquesas", &[], &[]),
    ("Mauritius Standard Time", "Indian/Mauritius", &[
        ("RE", "Indian/Reunion"), ("SC", "Indian/Mahe"),
    ], &[]),
    ("Middle East Standard Time", "Asia/Beirut", &[], &[]),
    ("Montevideo Standard Time", "America/Montevideo", &[], &[]),
    ("Morocco Standard Time", "Africa/Casablanca", &[], &["Africa/El_Aaiun"]),
    ("Mountain Standard Time", "America/Denver", &[
        ("CA", "America/Cambridge_Bay"), ("MX", "America/Ciudad_Juarez"),
    ], &["America/Boise", "US/Mountain"]),
    ("Mountain Standard Time (Mexico)", "America/Mazatlan", &[], &[]),
    ("Myanmar Standard Time", "Asia/Yangon", &[("CC", "Indian/Cocos")], &["Asia/Rangoon"]),
    ("N. Central Asia Standard Time", "Asia/Novosibirsk", &[], &[]),
    ("Namibia Standard Time", "Africa/Windhoek", &[], &[]),
    ("Nepal Standard Time", "Asia/Kathmandu", &[], &["Asia/Katmandu"]),
    ("New Zealand Standard Time", "Pacific/Auckland", &[("AQ", "Antarctica/McMurdo")], &[]),
    ("Newfoundland Standard Time", "America/St_Johns", &[], &[]),
    ("Norfolk Standard Time", "Pacific/Norfolk", &[], &[]),
    ("North Asia East Standard Time", "Asia/Irkutsk", &[], &[]),
    ("North Asia Standard Time", "Asia/Krasnoyarsk", &[], &["Asia/Novokuznetsk"]),
    ("North Korea Standard Time", "Asia/Pyongyang", &[], &[]),
    ("Omsk Standard Time", "Asia/Omsk", &[], &[]),
    ("Pacific SA Standard Time", "America/Santiago", &[], &[]),
    ("Pacific Standard Time", "America/Los_Angeles", &[], &["US/Pacific"]),
    ("Pacific Standard Time (Mexico)", "America/Tijuana", &[], &[]),
    ("Pakistan Standard Time", "Asia/Karachi", &[], &[]),
    ("Paraguay Standard Time", "America/Asuncion", &[], &[]),
    ("Qyzylorda Standard Time", "Asia/Qyzylorda", &[], &[]),
    ("Romance Standard Time", "Europe/Paris", &[
        ("BE", "Europe/Brussels"), ("DK", "Europe/Copenhagen"), ("ES", "Europe/Madrid"),
    ], &["Africa/Ceuta"]),
    ("Russia Time Zone 10", "Asia/Srednekolymsk", &[], &[]),
    ("Russia Time Zone 11", "Asia/Kamchatka", &[], &["Asia/Anadyr"]),
    ("Russia Time Zone 3", "Europe/Samara", &[], &[]),
    ("Russian Standard Time", "Europe/Moscow", &[("UA", "Europe/Simferopol")], &["Europe/Kirov"]),
    ("SA Eastern Standard Time", "America/Cayenne", &[
        ("AQ", "Antarctica/Rothera"), ("BR", "America/Fortaleza"), ("FK", "Atlantic/Stanley"),
        ("SR", "America/Paramaribo"),
    ], &[
        "America/Belem", "America/Maceio", "America/Recife", "America/Santarem",
        "Antarctica/Palmer",
    ]),
    ("SA Pacific Standard Time", "America/Bogota", &[
        ("BR", "America/Rio_Branco"), ("CA", "America/Coral_Harbour"), ("EC", "America/Guayaquil"),
        ("JM", "America/Jamaica"), ("KY", "America/Cayman"), ("PA", "America/Panama"),
        ("PE", "America/Lima"),
    ], &["America/Eirunepe"]),
    ("SA Western Standard Time", "America/La_Paz", &[
        ("AG", "America/Antigua"), ("AI", "America/Anguilla"), ("AW", "America/Aruba"),
        ("BB", "America/Barbados"), ("BL", "America/St_Barthelemy"), ("BQ", "America/Kralendijk"),
        ("BR", "America/Manaus"), ("CA", "America/Blanc-Sablon"), ("CW", "America/Curacao"),
        ("DM", "America/Dominica"), ("DO", "America/Santo_Domingo"), ("GD", "America/Grenada"),
        ("GP", "America/Guadeloupe"), ("GY", "America/Guyana"), ("KN", "America/St_Kitts"),
        ("LC", "America/St_Lucia"), ("MF", "America/Marigot"), ("MQ", "America/Martinique"),
        ("MS", "America/Montserrat"), ("PR", "America/Puerto_Rico"),
        ("SX", "America/Lower_Princes"), ("TT", "America/Port_of_Spain"),
        ("VC", "America/St_Vincent"), ("VG", "America/Tortola"), ("VI", "America/St_Thomas"),
    ], &["America/Boa_Vista", "America/Porto_Velho"]),
    ("SE Asia Standard Time", "Asia/Bangkok", &[
        ("AQ", "Antarctica/Davis"), ("CX", "Indian/Christmas"), ("ID", "Asia/Jakarta"),
        ("KH", "Asia/Phnom_Penh"), ("LA", "Asia/Vientiane"), ("VN", "Asia/Saigon"),
    ], &["Asia/Pontianak", "Asia/Ho_Chi_Minh"]),
    ("Saint Pierre Standard Time", "America/Miquelon", &[], &[]),
    ("Sakhalin Standard Time", "Asia/Sakhalin", &[], &[]),
    ("Samoa Standard Time", "Pacific/Apia", &[], &[]),
    ("Sao Tome Standard Time", "Africa/Sao_Tome", &[], &[]),
    ("Saratov Standard Time", "Europe/Saratov", &[], &[]),
    ("Singapore Standard Time", "Asia/Singapore", &[
        ("BN", "Asia/Brunei"), ("ID", "Asia/Makassar"), ("MY", "Asia/Kuala_Lumpur"),
        ("PH", "Asia/Manila"),
    ], &["Asia/Kuching", "Singapore"]),
    ("South Africa Standard Time", "Africa/Johannesburg", &[
        ("BI", "Africa/Bujumbura"), ("BW", "Africa/Gaborone"), ("CD", "Africa/Lubumbashi"),
        ("LS", "Africa/Maseru"), ("MW", "Africa/Blantyre"), ("MZ", "Africa/Maputo"),
        ("RW", "Africa/Kigali"), ("SZ", "Africa/Mbabane"), ("ZM", "Africa/Lusaka"),
        ("ZW", "Africa/Harare"),
    ], &[]),
    ("South Sudan Standard Time", "Africa/Juba", &[], &[]),
    ("Sri Lanka Standard Time", "Asia/Colombo", &[], &[]),
    ("Sudan Standard Time", "Africa/Khartoum", &[], &[]),
    ("Syria Standard Time", "Asia/Damascus", &[], &[]),
    ("Taipei Standard Time", "Asia/Taipei", &[], &["ROC"]),
    ("Tasmania Standard Time", "Australia/Hobart", &[], &["Antarctica/Macquarie"]),
    ("Tocantins Standard Time", "America/Araguaina", &[], &[]),
    ("Tokyo Standard Time", "Asia/Tokyo", &[
        ("ID", "Asia/Jayapura"), ("PW", "Pacific/Palau"), ("TL", "Asia/Dili"),
    ], &["Japan"]),
    ("Tomsk Standard Time", "Asia/Tomsk", &[], &[]),
    ("Tonga Standard Time", "Pacific/Tongatapu", &[], &[]),
    ("Transbaikal Standard Time", "Asia/Chita", &[], &[]),
    ("Turkey Standard Time", "Europe/Istanbul", &[], &["Asia/Istanbul"]),
    ("Turks And Caicos Standard Time", "America/Grand_Turk", &[], &[]),
    ("US Eastern Standard Time", "America/Indianapolis", &[], &[
        "America/Indiana/Indianapolis", "America/Indiana/Marengo", "America/Indiana/Vevay",
    ]),
    ("US Mountain Standard Time", "America/Phoenix", &[
        ("CA", "America/Creston"), ("MX", "America/Hermosillo"),
    ], &["America/Dawson_Creek", "America/Fort_Nelson", "US/Arizona"]),
    ("UTC", "Etc/UTC", &[], &["UTC", "GMT", "Etc/GMT", "Etc/UCT", "Etc/Universal"]),
    ("UTC+12", "Etc/GMT-12", &[
        ("KI", "Pacific/Tarawa"), ("MH", "Pacific/Majuro"), ("NR", "Pacific/Nauru"),
        ("TV", "Pacific/Funafuti"), ("UM", "Pacific/Wake"), ("WF", "Pacific/Wallis"),
    ], &["Pacific/Kwajalein"]),
    ("UTC+13", "Etc/GMT-13", &[
        ("KI", "Pacific/Enderbury"), ("TK", "Pacific/Fakaofo"),
    ], &["Pacific/Kanton"]),
    ("UTC-02", "Etc/GMT+2", &[
        ("BR", "America/Noronha"), ("GS", "Atlantic/South_Georgia"),
    ], &[]),
    ("UTC-08", "Etc/GMT+8", &[("PN", "Pacific/Pitcairn")], &[]),
    ("UTC-09", "Etc/GMT+9", &[("PF", "Pacific/Gambier")], &[]),
    ("UTC-11", "Etc/GMT+11", &[
        ("AS", "Pacific/Pago_Pago"), ("NU", "Pacific/Niue"), ("UM", "Pacific/Midway"),
    ], &[]),
    ("Ulaanbaatar Standard Time", "Asia/Ulaanbaatar", &[], &["Asia/Ulan_Bator"]),
    ("Venezuela Standard Time", "America/Caracas", &[], &[]),
    ("Vladivostok Standard Time", "Asia/Vladivostok", &[], &["Asia/Ust-Nera"]),
    ("Volgograd Standard Time", "Europe/Volgograd", &[], &[]),
    ("W. Australia Standard Time", "Australia/Perth", &[], &[]),
    ("W. Central Africa Standard Time", "Africa/Lagos", &[
        ("AO", "Africa/Luanda"), ("BJ", "Africa/Porto-Novo"), ("CD", "Africa/Kinshasa"),
        ("CF", "Africa/Bangui"), ("CG", "Africa/Brazzaville"), ("CM", "Africa/Douala"),
        ("DZ", "Africa/Algiers"), ("GA", "Africa/Libreville"), ("GQ", "Africa/Malabo"),
        ("NE", "Africa/Niamey"), ("TD", "Africa/Ndjamena"), ("TN", "Africa/Tunis"),
    ], &[]),
    ("W. Europe Standard Time", "Europe/Berlin", &[
        ("AD", "Europe/Andorra"), ("AT", "Europe/Vienna"), ("CH", "Europe/Zurich"),
        ("GI", "Europe/Gibraltar"), ("IT", "Europe/Rome"), ("LI", "Europe/Vaduz"),
        ("LU", "Europe/Luxembourg"), ("MC", "Europe/Monaco"), ("MT", "Europe/Malta"),
        ("NL", "Europe/Amsterdam"), ("NO", "Europe/Oslo"), ("SE", "Europe/Stockholm"),
        ("SJ", "Arctic/Longyearbyen"), ("SM", "Europe/San_Marino"), ("VA", "Europe/Vatican"),
    ], &["Europe/Busingen"]),
    ("W. Mongolia Standard Time", "Asia/Hovd", &[], &[]),
    ("West Asia Standard Time", "Asia/Tashkent", &[
        ("AQ", "Antarctica/Mawson"), ("KZ", "Asia/Oral"), ("MV", "Indian/Maldives"),
        ("TF", "Indian/Kerguelen"), ("TJ", "Asia/Dushanbe"), ("TM", "Asia/Ashgabat"),
    ], &[
        "Asia/Aqtau", "Asia/Aqtobe", "Asia/Atyrau", "Asia/Samarkand", "Asia/Almaty",
        "Asia/Qostanay",
    ]),
    ("West Bank Standard Time", "Asia/Hebron", &[], &["Asia/Gaza"]),
    ("West Pacific Standard Time", "Pacific/Port_Moresby", &[
        ("AQ", "Antarctica/DumontDUrville"), ("FM", "Pacific/Truk"), ("GU", "Pacific/Guam"),
        ("MP", "Pacific/Saipan"),
    ], &["Pacific/Chuuk"]),
    ("Yakutsk Standard Time", "Asia/Yakutsk", &[], &["Asia/Khandyga"]),
    ("Yukon Standard Time", "America/Whitehorse", &[], &["America/Dawson"]),
];

pub fn iana_to_windows(iana_timezone: &str) -> Option<&'static str> {
    let zone = iana_timezone.trim().to_ascii_lowercase();
    if zone.is_empty() {
        return None;
    }
    static MAP: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
    let map = MAP.get_or_init(|| {
        let mut m = HashMap::new();
        for &(win_id, primary, regions, aliases) in ZONES {
            m.insert(primary.to_ascii_lowercase(), win_id);
            for &(_, r_zone) in regions {
                m.insert(r_zone.to_ascii_lowercase(), win_id);
            }
            for &alias in aliases {
                m.insert(alias.to_ascii_lowercase(), win_id);
            }
        }
        m
    });
    map.get(&zone).copied()
}

/// Default primary language for an ISO-2 country code (used for dynamic exit-IP alignment).
pub fn default_locale_for_country(country_code: &str) -> String {
    let cc = country_code.trim().to_ascii_uppercase();
    let lang = match cc.as_str() {
        "CN" | "HK" | "TW" | "MO" => "zh",
        "JP" => "ja",
        "KR" | "KP" => "ko",
        "DE" | "AT" | "CH" | "LI" => "de",
        "FR" | "BE" | "LU" | "MC" => "fr",
        "ES" | "MX" | "AR" | "CO" | "CL" | "PE" | "VE" | "EC" | "GT" | "CU" | "BO" | "DO"
        | "HN" | "PY" | "SV" | "NI" | "CR" | "PA" | "UY" | "PR" => "es",
        "PT" | "BR" | "AO" | "MZ" => "pt",
        "IT" | "SM" | "VA" => "it",
        "NL" | "SR" => "nl",
        "RU" | "BY" | "KZ" | "KG" => "ru",
        "UA" => "uk",
        "PL" => "pl",
        "CZ" => "cs",
        "SK" => "sk",
        "HU" => "hu",
        "RO" | "MD" => "ro",
        "BG" => "bg",
        "GR" | "CY" => "el",
        "TR" => "tr",
        "SE" => "sv",
        "NO" => "nb",
        "DK" => "da",
        "FI" => "fi",
        "IS" => "is",
        "EE" => "et",
        "LV" => "lv",
        "LT" => "lt",
        "HR" => "hr",
        "SI" => "sl",
        "RS" | "ME" | "BA" => "sr",
        "TH" => "th",
        "VN" => "vi",
        "ID" => "id",
        "MY" | "BN" => "ms",
        "IN" => "hi",
        "IL" => "he",
        "SA" | "AE" | "EG" | "QA" | "KW" | "BH" | "OM" | "JO" | "LB" | "IQ" | "MA" | "DZ"
        | "TN" => "ar",
        "IR" => "fa",
        "PK" => "ur",
        "BD" => "bn",
        "KH" => "km",
        "MM" => "my",
        "MN" => "mn",
        "GE" => "ka",
        "AM" => "hy",
        "AZ" => "az",
        "UZ" => "uz",
        _ => "en",
    };
    format!("{lang}-{cc}")
}

fn ipv4_octets(address: &str) -> Option<[u8; 4]> {
    let trimmed = address.trim();
    let stripped = if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("::ffff:") {
        &trimmed[7..]
    } else {
        trimmed
    };
    let parts: Vec<&str> = stripped.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut out = [0u8; 4];
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let val: u16 = part.parse().ok()?;
        if val > 255 {
            return None;
        }
        out[i] = val as u8;
    }
    Some(out)
}

const DOMESTIC_PREFIXES: &[(u8, u8)] = &[
    (114, 114),
    (223, 5),
    (223, 6),
    (119, 29),
    (180, 76),
];

const DOMESTIC_RESOLVERS: &[[u8; 4]] = &[
    [1, 2, 4, 8],
    [210, 2, 4, 8],
    [182, 254, 116, 116],
    [101, 226, 4, 6],
    [218, 30, 118, 6],
    [123, 125, 81, 6],
    [140, 207, 198, 6],
    [202, 96, 128, 86],
    [202, 96, 134, 33],
];

pub fn is_domestic_dns(address: &str) -> bool {
    let Some(parts) = ipv4_octets(address) else {
        return false;
    };
    DOMESTIC_PREFIXES.contains(&(parts[0], parts[1])) || DOMESTIC_RESOLVERS.contains(&parts)
}

pub fn is_local_dns(address: &str) -> bool {
    let Some(parts) = ipv4_octets(address) else {
        return false;
    };
    parts[0] == 10
        || (parts[0] == 192 && parts[1] == 168)
        || (parts[0] == 172 && (16..=31).contains(&parts[1]))
}
