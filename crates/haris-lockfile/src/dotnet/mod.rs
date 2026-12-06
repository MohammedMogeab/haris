//! .NET: NuGet lockfiles and manifests, and `.deps.json` files of built applications.

pub mod core_deps;
pub mod nuget_config;
pub mod nuget_lock;
pub mod packages_props;

use crate::Error;

/// Parses an XML document, reporting errors like other parse failures.
pub(crate) fn parse_xml(input: &[u8]) -> Result<roxmltree::Document<'_>, Error> {
    let text = std::str::from_utf8(input).map_err(|e| Error::Format {
        line: 0,
        message: format!("invalid UTF-8: {e}"),
    })?;
    let options = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..roxmltree::ParsingOptions::default()
    };
    roxmltree::Document::parse_with_options(text, options).map_err(|e| Error::Format {
        line: e.pos().row as usize,
        message: format!("XML syntax error: {e}"),
    })
}

/// Checks that the root element has the expected local name.
pub(crate) fn expect_root<'a, 'i>(
    doc: &'a roxmltree::Document<'i>,
    name: &str,
) -> Result<roxmltree::Node<'a, 'i>, Error> {
    let root = doc.root_element();
    if root.tag_name().name() != name {
        return Err(Error::Format {
            line: 1,
            message: format!(
                "expected element type <{name}> but have <{}>",
                root.tag_name().name()
            ),
        });
    }
    Ok(root)
}

/// The value of attribute `name` (matched by local name), or "".
pub(crate) fn attr<'a>(node: &roxmltree::Node<'a, '_>, name: &str) -> &'a str {
    node.attributes()
        .find(|a| a.name() == name)
        .map_or("", |a| a.value())
}

/// Child elements with local name `name`.
pub(crate) fn children<'a, 'i>(
    node: &roxmltree::Node<'a, 'i>,
    name: &'a str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> + 'a {
    node.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}
