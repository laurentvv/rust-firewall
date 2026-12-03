use thiserror::Error;

/// Structured reason why a rule cannot be compiled into WFP filters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleProblem {
    IcmpWithPorts,
    IcmpWithIpv6,
    IcmpV6WithIpv4,
    MixedAddressFamilies,
    InvalidExpression(String),
    NoResolvableApps,
}

impl RuleProblem {
    pub fn message_en(&self) -> String {
        match self {
            Self::IcmpWithPorts => "ICMP rules cannot specify ports".into(),
            Self::IcmpWithIpv6 => "ICMP is IPv4 only; use icmpv6 for IPv6 addresses".into(),
            Self::IcmpV6WithIpv4 => "ICMPv6 is IPv6 only; use icmp for IPv4 addresses".into(),
            Self::MixedAddressFamilies => "a rule cannot mix IPv4 and IPv6 addresses".into(),
            Self::InvalidExpression(detail) => format!("invalid expression: {detail}"),
            Self::NoResolvableApps => "none of its applications could be resolved".into(),
        }
    }

    /// The message in the interface language.
    pub fn message_localized(&self) -> String {
        match crate::i18n::language() {
            crate::i18n::Language::En => self.message_en(),
            crate::i18n::Language::Fr => self.message_fr(),
        }
    }

    pub fn message_fr(&self) -> String {
        match self {
            Self::IcmpWithPorts => "les règles ICMP ne peuvent pas spécifier de ports".into(),
            Self::IcmpWithIpv6 => {
                "ICMP concerne uniquement IPv4 ; utilisez ICMPv6 pour les adresses IPv6".into()
            }
            Self::IcmpV6WithIpv4 => {
                "ICMPv6 concerne uniquement IPv6 ; utilisez ICMP pour les adresses IPv4".into()
            }
            Self::MixedAddressFamilies => {
                "une règle ne peut pas mélanger des adresses IPv4 et IPv6".into()
            }
            Self::InvalidExpression(detail) => format!("expression invalide : {detail}"),
            Self::NoResolvableApps => "aucune de ses applications n'a pu être résolue".into(),
        }
    }
}

impl std::fmt::Display for RuleProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message_en())
    }
}

#[derive(Debug, Error)]
pub enum FwError {
    #[error("Administrator privileges are required for WFP operations")]
    ElevationRequired,

    #[error(
        "WFP API error in {op}: {} (0x{code:08X})",
        crate::wfp::ids::wfp_error_name(*code).unwrap_or("unknown status")
    )]
    Wfp { op: &'static str, code: u32 },

    #[error("Invalid rule expression '{expr}': {reason}")]
    RuleParse { expr: String, reason: String },

    #[error("Rule '{name}' cannot be applied: {problem}")]
    RuleInapplicable { name: String, problem: RuleProblem },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Config serialization error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("Config deserialization error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("{0}")]
    Other(String),
}

impl FwError {
    /// Human-readable message in the interface language, for the desktop UI.
    pub fn display_localized(&self) -> String {
        match crate::i18n::language() {
            crate::i18n::Language::En => self.to_string(),
            crate::i18n::Language::Fr => self.display_fr(),
        }
    }

    /// Human-readable message in French.
    pub fn display_fr(&self) -> String {
        match self {
            Self::ElevationRequired => {
                "Des privilèges administrateur sont requis pour les opérations WFP.".into()
            }
            Self::Wfp { op, code } => {
                let name = crate::wfp::ids::wfp_error_name(*code).unwrap_or("code inconnu");
                format!("Erreur API WFP ({op}) : {name} (0x{code:08X})")
            }
            Self::RuleParse { expr, reason } => {
                format!("Expression de règle invalide « {expr} » : {reason}")
            }
            Self::RuleInapplicable { name, problem } => {
                format!(
                    "La règle « {name} » ne peut pas être appliquée : {}",
                    problem.message_localized()
                )
            }
            Self::Io(e) => format!("Erreur d'entrée/sortie : {e}"),
            Self::TomlSer(e) => format!("Erreur de sérialisation de la configuration : {e}"),
            Self::TomlDe(e) => format!("Erreur de lecture de la configuration : {e}"),
            Self::Other(msg) => msg.clone(),
        }
    }
}

pub type Result<T> = std::result::Result<T, FwError>;
