//! Each pinned build gets only its own capabilities.
use super::{Element, InterfaceNode, interface_document};
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use wasm_bindgen::{JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::future_to_promise;

#[wasm_bindgen(module = "/src/moderator_host.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = attachModerator)]
    fn attach(
        frame: &Element,
        html: &str,
        guidelines: js_sys::Uint8Array,
        read: JsValue,
        current: JsValue,
        journal_enabled: bool,
        signing_digest: JsValue,
        publisher: bool,
        push: JsValue,
    ) -> Result<(), JsValue>;
}

// A collection path requests verification, never authority. Both file identities
// come from the locally compiled release. Only these bytes enter the document.
const PINS: &str = include_str!("moderator-assets.json");
const PUBLISHER_PINS: &str = include_str!("publisher-assets.json");
const PAYMENT_PINS: &str = include_str!("publisher-signing-assets.json");
const PAYMENT_ROOT: Option<&str> = option_env!("WEEB3_PUBLISHER_SIGNING_ROOT");
const UPLOAD_PINS: &str = include_str!("publisher-upload-assets.json");
const UPLOAD_ROOT: Option<&str> =
    Some("48770ea2e095519c869c247aba5b368d50e3475a65d54c54a0d7c2ec9a647bdb");
const PUBLISHER_ROOT: Option<&str> =
    Some("363607cffadf972abd4ca6d1338989418e28a0a6bbfc06931de052ca33f4fbc2");
const PARTICIPATION_PINS: &str = include_str!("moderator-participation-assets.json");
const JOURNAL_PINS: &str = include_str!("moderator-journal-assets.json");
const SIGNING_PINS: &str = include_str!("moderator-signing-assets.json");
const SIGNING_ROOT: Option<&str> = option_env!("WEEB3_MODERATOR_SIGNING_ROOT");
const JOURNAL_ROOT: &str = "a626cd8de8d90a357b468fee2f343e99560c190a8b5a492dae928a997475793b";
const PARTICIPATION_ROOT: &str = "735918504ff70f3e16537c1928bc2a9358a37c409a59582f9ea6a95e6c7d6be6";
const APPROVED_ROOT: &str = "e6878de5930b657c3635637d720c6613af38dd531842e550bbf9090692175f03";
const OLD_ROOT: &str = "05aa9220d88f70b5e4e05d4c501477f77f96ef5d05311a5f7000f1c2b6881ffc";
type Load<T> = Result<T, &'static str>;

pub(super) fn on_local_shell() -> bool {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .as_deref()
        == Some("https://localhost:8080")
}

pub(super) fn matches_release(resource: &str) -> bool {
    crate::bzz_stream::parse_bzz_resource(resource).is_some_and(|r| {
        let root = hex::encode(r.reference);
        matches!(r.path.as_str(), "isolated-moderator" | "isolated-publisher")
            || [OLD_ROOT, APPROVED_ROOT, PARTICIPATION_ROOT, JOURNAL_ROOT].contains(&root.as_str())
            || PUBLISHER_ROOT == Some(root.as_str())
            || PAYMENT_ROOT == Some(root.as_str())
            || UPLOAD_ROOT == Some(root.as_str())
            || SIGNING_ROOT == Some(root.as_str())
    })
}

async fn asset(
    node: &InterfaceNode,
    root: &str,
    generation: u64,
    (path, size, hash): (&str, u64, &str),
) -> Load<Vec<u8>> {
    let current =
        || node.network_id() == 10 && crate::stream::result_view_request_is_current(generation);
    if !current() {
        return Err("This application requires Swarm testnet.");
    }
    let metadata = node
        .resolve_bzz(format!("{root}/{path}"))
        .await
        .ok_or("Could not resolve an application file on Swarm.")?;
    if !current() || metadata.size != size {
        return Err("Selection changed or a file has the wrong length.");
    }
    let (bytes, _) = node
        .acquire_resolved_range(metadata, 0, size - 1)
        .await
        .ok_or("Could not retrieve an application file from Swarm.")?;
    if !current() || bytes.len() as u64 != size || hex::encode(Sha256::digest(&bytes)) != hash {
        return Err("Selection changed or verification failed.");
    }
    Ok(bytes)
}

pub(super) async fn load(node: &InterfaceNode, resource: &str, generation: u64) -> Load<Element> {
    let parsed =
        crate::bzz_stream::parse_bzz_resource(resource).ok_or("Invalid Moderator reference.")?;
    let root = hex::encode(&parsed.reference);
    let publisher = parsed.path == "isolated-publisher";
    let uploads = publisher
        && UPLOAD_ROOT == Some(root.as_str())
        && PAYMENT_ROOT != Some(root.as_str())
        && PUBLISHER_ROOT != Some(root.as_str());
    let payments = uploads
        || (publisher
            && PAYMENT_ROOT == Some(root.as_str())
            && PUBLISHER_ROOT != Some(root.as_str()));
    if publisher
        && (root.len() != 64
            || (!payments && PUBLISHER_ROOT != Some(root.as_str()))
            || SIGNING_ROOT == Some(root.as_str())
            || [OLD_ROOT, APPROVED_ROOT, PARTICIPATION_ROOT, JOURNAL_ROOT].contains(&root.as_str()))
    {
        return Err("Publisher release not approved for this viewer.");
    }
    let signing = root.len() == 64
        && SIGNING_ROOT == Some(root.as_str())
        && ![JOURNAL_ROOT, PARTICIPATION_ROOT, APPROVED_ROOT, OLD_ROOT].contains(&root.as_str());
    let journal = root == JOURNAL_ROOT || signing;
    let integrated = publisher || root == PARTICIPATION_ROOT || journal;
    if !publisher
        && ((!integrated && root != APPROVED_ROOT)
            || parsed.path != "isolated-moderator"
            || UPLOAD_ROOT == Some(root.as_str())
            || PAYMENT_ROOT == Some(root.as_str())
            || PUBLISHER_ROOT == Some(root.as_str()))
    {
        return Err(
            "This release predates isolated sessions. Open the isolated Moderator collection.",
        );
    }
    let [page, rules]: [(&str, u64, &str); 2] = serde_json::from_str(if uploads {
        UPLOAD_PINS
    } else if payments {
        PAYMENT_PINS
    } else if publisher {
        PUBLISHER_PINS
    } else if signing {
        SIGNING_PINS
    } else if journal {
        JOURNAL_PINS
    } else if integrated {
        PARTICIPATION_PINS
    } else {
        PINS
    })
    .map_err(|_| "Invalid application pins.")?;
    super::render_text_result("Retrieving and verifying the application from Swarm…");
    let (html, guidelines) = futures::try_join!(
        asset(node, &root, generation, page),
        asset(node, &root, generation, rules)
    )?;
    let html = std::str::from_utf8(&html).map_err(|_| "Invalid application HTML.")?;
    // The participation build already binds the existing wallet controls.
    // Only the previous connection preview needs its original adapter.
    let legacy;
    let html = if integrated {
        html
    } else {
        legacy = connection_document(html)?;
        legacy.as_str()
    };
    let frame = interface_document()
        .create_element("iframe")
        .map_err(|_| "Frame unavailable.")?;
    for (name, value) in [
        ("sandbox", "allow-scripts allow-downloads"),
        ("referrerpolicy", "no-referrer"),
        (
            "title",
            if publisher {
                "Swarm Publish"
            } else {
                "Swarm Review · Chiado connection preview"
            },
        ),
        ("width", "100%"),
        ("height", "640"),
    ] {
        frame
            .set_attribute(name, value)
            .map_err(|_| "Could not configure isolated frame.")?;
    }
    let live = node.clone();
    let current = Closure::<dyn Fn() -> bool>::new(move || {
        live.network_id() == 10 && crate::stream::result_view_request_is_current(generation)
    });
    let source = node.clone();
    let read = Closure::<dyn Fn(String) -> js_sys::Promise>::new(move |reference: String| {
        let source = source.clone();
        future_to_promise(async move {
            if source.network_id() != 10
                || !crate::stream::result_view_request_is_current(generation)
            {
                return Err("CANCELLED".into());
            }
            Ok(source.review_resource(reference).await.into())
        })
    });
    let push = if uploads {
        let source = node.clone();
        Closure::<dyn Fn(String, js_sys::Uint8Array, js_sys::Uint8Array) -> js_sys::Promise>::new(
            move |address, data, stamp| {
                let source = source.clone();
                future_to_promise(async move {
                    if source.network_id() != 10
                        || !crate::stream::result_view_request_is_current(generation)
                    {
                        return Err("CANCELLED".into());
                    }
                    Ok(source
                        .push_publisher_chunk(address, data, stamp)
                        .await
                        .into())
                })
            },
        )
        .into_js_value()
    } else {
        JsValue::UNDEFINED
    };
    // This synchronous verifier is held by the trusted shell, never the frame.
    let digest = if signing || payments {
        Closure::<dyn Fn(String) -> String>::new(|input: String| {
            let bytes = match input.strip_prefix("0x") {
                Some(raw) => match hex::decode(raw) {
                    Ok(b) => b,
                    Err(_) => return String::new(),
                },
                None => input.into_bytes(),
            };
            format!("0x{}", hex::encode(crate::conventions::keccak256(&bytes)))
        })
        .into_js_value()
    } else {
        JsValue::UNDEFINED
    };
    attach(
        &frame,
        html,
        js_sys::Uint8Array::from(guidelines.as_slice()),
        read.into_js_value(),
        current.into_js_value(),
        journal,
        digest,
        publisher,
        push,
    )
    .map_err(|_| "Isolated Moderator requires the trusted local viewer.")?;
    Ok(frame)
}

// The source document has already passed its complete release hash. Bind only
// the local connection adapter into that one module. Replace the old CSP digest
// instead of adding an executable origin or allowing arbitrary inline scripts.
fn connection_document(html: &str) -> Load<String> {
    let (prefix, rest) = html
        .split_once("<script type=\"module\">")
        .ok_or("Missing release module.")?;
    let (module, suffix) = rest
        .split_once("</script>")
        .ok_or("Missing module terminator.")?;
    let digest = |s: &str| format!("'sha256-{}'", STANDARD.encode(Sha256::digest(s.as_bytes())));
    let original = digest(module);
    let marker = "statusLine.textContent = 'Public case review and encrypted vote recovery only. Wallet access is disabled.';";
    if !prefix.contains(&original) || !module.contains(marker) {
        return Err("Moderator bootstrap does not match the approved release.");
    }
    let adapter = include_str!("moderator_connection.js").replace("\r\n", "\n");
    let script = format!(
        "{}\n{}",
        module.replacen(marker, "mountConnection();", 1).replace(
            "op === 'read' ? 125000 : 20000",
            "op === 'connectChiado' ? 120000 : op === 'read' ? 125000 : 20000"
        ),
        adapter
    );
    if script.to_ascii_lowercase().contains("</script") {
        return Err("Invalid connection module.");
    }
    let prefix = prefix.replacen(&original, &digest(&script), 1);
    Ok(format!(
        "{prefix}<script type=\"module\">{script}</script>{suffix}"
    ))
}
