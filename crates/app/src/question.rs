//! What OpenVPN asks when it needs a sign-in, and how to answer it.

use gtk::glib;

/// Something the VPN needs from the user before it can continue.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Question {
    pub realm: String,
    pub needs_username: bool,
    pub needs_password: bool,
    pub code: Option<CodePrompt>,
    pub was_rejected: bool,
    challenge: Option<Challenge>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct CodePrompt {
    pub text: String,
    pub is_visible: bool,
}

/// A second sign-in step, which the server asks for after the password.
#[derive(Debug, Clone, PartialEq)]
pub struct Challenge {
    state: String,
    username: String,
    prompt: CodePrompt,
}

fn or_code(text: &str) -> String {
    if text.trim().is_empty() {
        "Code".into()
    } else {
        text.trim().into()
    }
}

impl Challenge {
    pub fn parse(request: &str) -> Option<Self> {
        let mut fields = request.split_once("CRV1:")?.1.splitn(4, ':');
        let (flags, state, username, text) = (
            fields.next()?,
            fields.next()?,
            fields.next()?,
            fields.next()?,
        );
        let text = text.strip_suffix("']").unwrap_or(text);
        Some(Self {
            state: state.into(),
            username: String::from_utf8_lossy(&glib::base64_decode(username)).into_owned(),
            prompt: CodePrompt {
                text: or_code(text),
                is_visible: flags.split(',').any(|flag| flag == "E"),
            },
        })
    }
}

impl Question {
    pub fn parse(request: &str, challenge: Option<Challenge>) -> Option<Self> {
        let (realm, wanted) = request.strip_prefix("Need '")?.split_once("' ")?;
        if let Some(challenge) = challenge.filter(|_| realm == "Auth") {
            return Some(Self {
                realm: realm.into(),
                code: Some(challenge.prompt.clone()),
                challenge: Some(challenge),
                ..Self::default()
            });
        }
        let code = wanted
            .split_once(" SC:")
            .and_then(|(_, rest)| rest.split_once(','))
            .map(|(flags, text)| CodePrompt {
                text: or_code(text),
                is_visible: flags.parse::<u32>().unwrap_or_default() & 1 == 1,
            });
        Some(Self {
            realm: realm.into(),
            needs_username: wanted.starts_with("username/password"),
            needs_password: true,
            code,
            ..Self::default()
        })
    }

    pub fn is_second_step(&self) -> bool {
        self.challenge.is_some()
    }

    /// The username and password to send, with any code folded in the way OpenVPN expects.
    pub fn answer(&self, username: &str, password: &str, code: &str) -> (Option<String>, String) {
        if let Some(challenge) = &self.challenge {
            return (
                Some(challenge.username.clone()),
                format!("CRV1::{}::{code}", challenge.state),
            );
        }
        let password = match self.code {
            Some(_) => format!(
                "SCRV1:{}:{}",
                glib::base64_encode(password.as_bytes()),
                glib::base64_encode(code.as_bytes())
            ),
            None => password.into(),
        };
        (self.needs_username.then(|| username.into()), password)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn username_and_password() {
        let question = Question::parse("Need 'Auth' username/password", None).unwrap();
        assert_eq!(
            question.answer("sam", "pw", ""),
            (Some("sam".into()), "pw".into())
        );
    }

    #[test]
    fn key_password() {
        let question = Question::parse("Need 'Private Key' password", None).unwrap();
        assert_eq!(question.realm, "Private Key");
        assert_eq!(question.answer("", "pw", ""), (None, "pw".into()));
    }

    #[test]
    fn code_asked_together_with_the_password() {
        let question = Question::parse(
            "Need 'Auth' username/password SC:1,Enter the code, please",
            None,
        )
        .unwrap();
        assert_eq!(
            question.code,
            Some(CodePrompt {
                text: "Enter the code, please".into(),
                is_visible: true
            })
        );
        assert_eq!(question.answer("sam", "pw", "123").1, "SCRV1:cHc=:MTIz");
    }

    #[test]
    fn code_asked_afterwards() {
        let challenge =
            Challenge::parse("Verification Failed: 'Auth' ['CRV1:R,E:abc:c2Ft:Your code: now']");
        let question = Question::parse("Need 'Auth' username/password", challenge).unwrap();
        assert_eq!(question.code.as_ref().unwrap().text, "Your code: now");
        assert_eq!(
            question.answer("", "", "42"),
            (Some("sam".into()), "CRV1::abc::42".into())
        );
    }

    #[test]
    fn other_requests_are_ignored() {
        for request in [
            "",
            "Verification Failed: 'Auth'",
            "Need 'Auth",
            "Auth-Token:x",
        ] {
            assert_eq!(Question::parse(request, None), None);
        }
    }
}
