// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

use std::fmt::Write;
use std::time::Duration;

use http::{HeaderMap, HeaderValue, Uri, header, request::Parts};
use log::debug;
use percent_encoding::{AsciiSet, percent_decode_str, utf8_percent_encode};
use reqsign_core::crypto::CryptoProvider;
use reqsign_core::time::Timestamp;
use reqsign_core::{Result, SigningRequest};

use crate::constants::{
    AWS_QUERY_ENCODE_SET, AWS_URI_ENCODE_SET, X_AMZ_DATE, X_AMZ_S3_SESSION_TOKEN,
    X_AMZ_SECURITY_TOKEN,
};
use crate::{
    Credential, PayloadChecksumMode, PayloadHash, PercentEncodingMode, SessionTokenMode,
    UriPathNormalizationMode,
};

mod streaming;

pub use streaming::{StreamingSigner, sign_streaming_request_parts};

static AWS_URI_DOUBLE_ENCODE_SET: AsciiSet = AWS_URI_ENCODE_SET.remove(b'/');

const MAX_PRESIGN_LIFETIME: Duration = Duration::from_secs(604_800);
const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
#[doc(hidden)]
pub const SIGV4A_ALGORITHM: &str = "AWS4-ECDSA-P256-SHA256";
#[doc(hidden)]
pub const X_AMZ_REGION_SET: &str = "x-amz-region-set";
#[doc(hidden)]
pub const X_AMZ_SECURITY_TOKEN_QUERY: &str = "X-Amz-Security-Token";
const X_AMZ_S3_SESSION_TOKEN_QUERY: &str = "X-Amz-S3session-Token";

/// Build the canonical request using all staged headers and single URI encoding.
pub fn canonical_request_string(
    request: &SigningRequest,
    canonical_query: &[(String, String)],
) -> Result<String> {
    canonical_request_string_with_encoding(request, canonical_query, PercentEncodingMode::Single)
}

/// Build an AWS canonical request using all staged headers and the selected URI encoding.
///
/// SigV4a 4.0.0 advertises the full staged header list separately. Use the
/// same list here, including any `Authorization` header still present.
pub fn canonical_request_string_with_encoding(
    request: &SigningRequest,
    canonical_query: &[(String, String)],
    percent_encoding_mode: PercentEncodingMode,
) -> Result<String> {
    let signed_headers = request.header_name_to_vec_sorted();
    canonical_request_string_with_signed_headers(
        request,
        canonical_query,
        percent_encoding_mode,
        UriPathNormalizationMode::Disabled,
        &signed_headers,
        None,
    )
}

/// Build an AWS canonical request using the selected path normalization and encoding.
///
/// Both settings apply only to the canonical URI. Canonical header values have
/// leading and trailing ASCII spaces trimmed and runs of ASCII spaces collapsed.
/// Repeated values are joined with commas in request order. `Authorization`
/// never participates in canonicalization.
pub fn canonical_request_string_with_uri_options(
    request: &SigningRequest,
    canonical_query: &[(String, String)],
    percent_encoding_mode: PercentEncodingMode,
    uri_path_normalization_mode: UriPathNormalizationMode,
) -> Result<String> {
    let signed_headers = signed_header_names(request, &[], None);
    canonical_request_string_with_signed_headers(
        request,
        canonical_query,
        percent_encoding_mode,
        uri_path_normalization_mode,
        &signed_headers,
        None,
    )
}

/// Select the headers shared by the canonical request and authentication fields.
#[doc(hidden)]
pub fn signed_header_names<'a>(
    request: &'a SigningRequest,
    excluded_headers: &[String],
    excluded_session_token: Option<&str>,
) -> Vec<&'a str> {
    let mut names = request.header_name_to_vec_sorted();
    names.retain(|name| {
        *name != header::AUTHORIZATION.as_str()
            && Some(*name) != excluded_session_token
            && !excluded_headers
                .iter()
                .any(|excluded| excluded.eq_ignore_ascii_case(name))
    });
    names
}

/// Build the canonical request from the supplied list of signed header names.
#[doc(hidden)]
pub fn canonical_request_string_with_signed_headers(
    request: &SigningRequest,
    canonical_query: &[(String, String)],
    percent_encoding_mode: PercentEncodingMode,
    uri_path_normalization_mode: UriPathNormalizationMode,
    signed_headers: &[&str],
    payload_hash: Option<&PayloadHash>,
) -> Result<String> {
    let mut output = String::with_capacity(256);
    let path = uri_path_normalization_mode.normalize(&request.path);

    writeln!(output, "{}", request.method)
        .map_err(|e| reqsign_core::Error::unexpected(format!("failed to write method: {e}")))?;
    writeln!(
        output,
        "{}",
        canonical_uri_with_encoding(&path, percent_encoding_mode)?
    )
    .map_err(|e| reqsign_core::Error::unexpected(format!("failed to write encoded path: {e}")))?;
    writeln!(
        output,
        "{}",
        canonical_query
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&")
    )
    .map_err(|e| reqsign_core::Error::unexpected(format!("failed to write query: {e}")))?;

    for name in signed_headers {
        output.push_str(name);
        output.push(':');
        for (index, value) in request.headers.get_all(*name).into_iter().enumerate() {
            if index != 0 {
                output.push(',');
            }
            let value = value.to_str().map_err(|e| {
                reqsign_core::Error::request_invalid("invalid signed header value").with_source(e)
            })?;
            let mut segments = value.split(' ').filter(|segment| !segment.is_empty());
            if let Some(first) = segments.next() {
                output.push_str(first);
                for segment in segments {
                    output.push(' ');
                    output.push_str(segment);
                }
            }
        }
        output.push('\n');
    }
    writeln!(output)
        .map_err(|e| reqsign_core::Error::unexpected(format!("failed to write newline: {e}")))?;
    writeln!(output, "{}", signed_headers.join(";")).map_err(|e| {
        reqsign_core::Error::unexpected(format!("failed to write signed headers: {e}"))
    })?;

    output.push_str(PayloadHash::resolve(&request.headers, payload_hash)?);

    Ok(output)
}

/// Add headers shared by AWS SigV4-family algorithms.
///
/// Refresh any previous SigV4 or SigV4a header authentication. A date supplied
/// for first-time header signing is used as given.
///
/// When `Host` is absent, derive it from the URI authority and omit the
/// scheme's default port for HTTP and HTTPS.
///
/// Session tokens always use the standard AWS `x-amz-security-token` header.
/// Service-specific representations, such as the S3 Express CreateSession
/// token, are selected by the signing service configuration rather than
/// inferred from the request authority.
pub fn canonicalize_headers(
    request: &mut SigningRequest,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
) -> Result<()> {
    canonicalize_headers_with_payload(
        request,
        credential,
        expires_in,
        now,
        PayloadChecksumMode::XAmzSha256,
        None,
    )
}

/// Add shared signing headers using the standard session token and default checksum mode.
///
/// SigV4a 4.0.0 calls this entry point through its aws-core dependency.
#[doc(hidden)]
pub fn canonicalize_headers_with_standard_session_token(
    request: &mut SigningRequest,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
) -> Result<()> {
    canonicalize_headers(request, credential, expires_in, now)
}

/// Add shared AWS signing headers with the selected payload checksum mode.
#[doc(hidden)]
pub fn canonicalize_headers_with_payload(
    request: &mut SigningRequest,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    payload_checksum_mode: PayloadChecksumMode,
    payload_hash: Option<&PayloadHash>,
) -> Result<()> {
    remove_previous_header_authentication(&mut request.headers)?;

    if !request.headers.contains_key(header::HOST) {
        let host = match (request.scheme.as_str(), request.authority.port_u16()) {
            ("http", Some(80)) | ("https", Some(443)) => request.authority.host(),
            _ => request.authority.as_str(),
        };
        request.headers.insert(
            header::HOST,
            host.parse().map_err(|e| {
                reqsign_core::Error::unexpected(format!(
                    "failed to parse authority as header value: {e}"
                ))
            })?,
        );
    }

    if expires_in.is_some() {
        return Ok(());
    }

    if request.headers.get(X_AMZ_DATE).is_none() {
        let value = HeaderValue::try_from(now.format_iso8601()).map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to create date header: {e}"))
        })?;
        request.headers.insert(X_AMZ_DATE, value);
    }

    payload_checksum_mode.insert_header(&mut request.headers, payload_hash);

    if let Some(token) = &credential.session_token {
        let mut value = HeaderValue::from_str(token).map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to create security token header: {e}"))
        })?;
        value.set_sensitive(true);

        request.headers.insert(X_AMZ_SECURITY_TOKEN, value);
    }

    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AwsAuthentication {
    SigV4,
    SigV4S3Express,
    SigV4a,
}

impl AwsAuthentication {
    fn from_authorization(value: &HeaderValue) -> Option<Self> {
        let (algorithm, attributes) = value.to_str().ok()?.split_once(' ')?;
        let mut credential = None;
        let mut signed_headers = None;
        let mut signature = None;
        for attribute in attributes.split(',') {
            let (name, value) = attribute.trim().split_once('=')?;
            let field = match name {
                "Credential" => &mut credential,
                "SignedHeaders" => &mut signed_headers,
                "Signature" => &mut signature,
                _ => return None,
            };
            if field.replace(value).is_some() {
                return None;
            }
        }
        // SignedHeaders may be empty when the signer excluded every header.
        signed_headers?;
        if signature?.is_empty() {
            return None;
        }
        Self::from_credential_scope(algorithm, credential?)
    }

    fn from_credential_scope(algorithm: &str, credential: &str) -> Option<Self> {
        let (scope, service) = credential.strip_suffix("/aws4_request")?.rsplit_once('/')?;
        let (kind, scope) = if algorithm.eq_ignore_ascii_case(SIGV4_ALGORITHM) {
            let (scope, region) = scope.rsplit_once('/')?;
            if region.is_empty() {
                return None;
            }
            let kind = if service == "s3express" {
                Self::SigV4S3Express
            } else {
                Self::SigV4
            };
            (kind, scope)
        } else if algorithm.eq_ignore_ascii_case(SIGV4A_ALGORITHM) {
            (Self::SigV4a, scope)
        } else {
            return None;
        };
        let (key, date) = scope.rsplit_once('/')?;
        (!key.is_empty()
            && !service.is_empty()
            && date.len() == 8
            && date.bytes().all(|byte| byte.is_ascii_digit()))
        .then_some(kind)
    }
}

fn remove_previous_header_authentication(headers: &mut HeaderMap) -> Result<()> {
    let authorization = headers.get_all(header::AUTHORIZATION);
    let mut previous = authorization
        .iter()
        .enumerate()
        .filter_map(|(index, value)| {
            AwsAuthentication::from_authorization(value)
                .map(|authentication| (index, authentication))
        });
    let Some((index, authentication)) = previous.next() else {
        return Ok(());
    };
    if previous.next().is_some() {
        return Err(reqsign_core::Error::request_invalid(
            "multiple complete AWS Authorization values make retry authentication ambiguous",
        ));
    }

    let retained = authorization
        .iter()
        .enumerate()
        .filter(|(position, _)| *position != index)
        .map(|(_, value)| value.clone())
        .collect::<Vec<_>>();
    headers.remove(header::AUTHORIZATION);
    for value in retained {
        headers.append(header::AUTHORIZATION, value);
    }
    headers.remove(X_AMZ_DATE);
    let had_standard_token = headers.remove(X_AMZ_SECURITY_TOKEN).is_some();
    // With no standard token, a caller-supplied Express token on a request
    // signed with long-term credentials looks like a generated session token.
    if authentication == AwsAuthentication::SigV4S3Express && !had_standard_token {
        headers.remove(X_AMZ_S3_SESSION_TOKEN);
    }
    if authentication == AwsAuthentication::SigV4a {
        headers.remove(X_AMZ_REGION_SET);
    }
    Ok(())
}

/// Encode and sort the complete canonical query.
pub fn canonicalize_query(
    request: &SigningRequest,
    authentication_query: &[(String, String)],
) -> Vec<(String, String)> {
    canonicalize_query_pairs(request.query.iter().chain(authentication_query))
}

/// Canonicalize the query while keeping a deferred token in the wire fields.
#[doc(hidden)]
pub fn canonicalize_signing_query(
    request: &SigningRequest,
    authentication_query: &[(String, String)],
    excluded_session_token: Option<&str>,
) -> Result<Vec<(String, String)>> {
    let Some(token_name) = excluded_session_token else {
        return Ok(canonicalize_query(request, authentication_query));
    };

    if authentication_query
        .iter()
        .any(|(name, _)| name == token_name)
        && request.query.iter().any(|(name, _)| name == token_name)
    {
        return Err(reqsign_core::Error::request_invalid(
            "presigned query already contains the AWS session token parameter",
        ));
    }

    let signed_authentication = authentication_query
        .iter()
        .filter(|(name, _)| name != token_name);
    Ok(canonicalize_query_pairs(
        request.query.iter().chain(signed_authentication),
    ))
}

fn canonicalize_query_pairs<'a>(
    pairs: impl Iterator<Item = &'a (String, String)>,
) -> Vec<(String, String)> {
    let mut query = pairs
        .map(|(key, value)| {
            (
                utf8_percent_encode(key, &AWS_QUERY_ENCODE_SET).to_string(),
                utf8_percent_encode(value, &AWS_QUERY_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    query.sort();
    query
}

/// Encode a wire-ready path with the default single-encoding behavior.
pub fn canonical_uri(path: &str) -> Result<String> {
    canonical_uri_with_encoding(path, PercentEncodingMode::Single)
}

/// Encode a wire-ready path for use in an AWS canonical request.
///
/// This does not normalize path segments or modify the original wire path.
pub fn canonical_uri_with_encoding(
    path: &str,
    percent_encoding_mode: PercentEncodingMode,
) -> Result<String> {
    if percent_encoding_mode == PercentEncodingMode::Double {
        // The input is already the caller's encoded wire path. Do not decode it:
        // doing so would lose percent-escape spelling and reject non-UTF-8 bytes.
        return Ok(utf8_percent_encode(path, &AWS_URI_DOUBLE_ENCODE_SET).to_string());
    }

    // Keep the existing single-encoding behavior, including escape normalization
    // and rejection of percent-encoded non-UTF-8 bytes, for S3 compatibility.
    path.split('/')
        .map(|segment| {
            let decoded = percent_decode_str(segment).decode_utf8().map_err(|e| {
                reqsign_core::Error::request_invalid("failed to decode URI path segment")
                    .with_source(e)
            })?;
            Ok(utf8_percent_encode(&decoded, &AWS_URI_ENCODE_SET).to_string())
        })
        .collect::<Result<Vec<_>>>()
        .map(|segments| segments.join("/"))
}

/// Append encoded query pairs without rewriting existing wire query bytes.
pub fn append_query_pairs(uri: &Uri, pairs: &[(String, String)]) -> Result<Uri> {
    let mut pairs = pairs
        .iter()
        .map(|(key, value)| {
            (
                utf8_percent_encode(key, &AWS_QUERY_ENCODE_SET).to_string(),
                utf8_percent_encode(value, &AWS_QUERY_ENCODE_SET).to_string(),
            )
        })
        .collect::<Vec<_>>();
    pairs.sort();
    let fragment = pairs
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    append_query_fragment(uri, &fragment)
}

/// Append an encoded query fragment without rewriting existing wire query bytes.
pub fn append_query_fragment(uri: &Uri, fragment: &str) -> Result<Uri> {
    if fragment.is_empty() {
        return Ok(uri.clone());
    }

    let mut value = uri.to_string();
    match uri.query() {
        None => value.push('?'),
        Some(query) if !query.is_empty() && !query.ends_with('&') => value.push('&'),
        Some(_) => {}
    }
    value.push_str(fragment);

    value.parse().map_err(|e| {
        reqsign_core::Error::request_invalid("failed to append signing query").with_source(e)
    })
}

/// Stage removal of previous AWS query authentication before signing.
///
/// The callback sees the same URI that will be used for canonicalization and
/// query output. If it fails, the previous signed request remains intact.
#[doc(hidden)]
pub fn with_unsigned_uri(
    req: &mut Parts,
    presigning: bool,
    sign: impl FnOnce(&mut Parts) -> Result<()>,
) -> Result<()> {
    let Some(uri) = uri_without_query_authentication(&req.uri, presigning)? else {
        return sign(req);
    };

    let mut candidate = req.clone();
    candidate.uri = uri;
    sign(&mut candidate)?;

    req.uri = candidate.uri;
    req.headers = candidate.headers;
    Ok(())
}

fn uri_without_query_authentication(uri: &Uri, presigning: bool) -> Result<Option<Uri>> {
    let Some(query) = uri.query() else {
        return Ok(None);
    };
    let auth_fields = previous_query_authentication_fields(query)?;
    if auth_fields.is_empty() {
        return Ok(None);
    }

    // Retain the raw spelling and order, including visible empty fields.
    let mut retained = query
        .split_inclusive('&')
        .enumerate()
        .filter_map(|(index, pair)| (!auth_fields.contains(&index)).then_some(pair))
        .collect::<String>();

    // The presign appender reuses an existing trailing ampersand. With one
    // ampersand after a business field, the wire cannot distinguish reuse from
    // insertion. An ampersand alone or a repeated separator was already there.
    let ambiguous_separator =
        retained.len() > 1 && retained.ends_with('&') && !retained.ends_with("&&");
    if !presigning && !query.ends_with('&') && ambiguous_separator {
        retained.pop();
    }

    let mut path_and_query = uri.path().to_owned();
    if !retained.is_empty() {
        path_and_query.push('?');
        path_and_query.push_str(&retained);
    }
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(path_and_query.try_into().map_err(|err| {
        reqsign_core::Error::request_invalid("failed to remove AWS query authentication")
            .with_source(err)
    })?);
    Uri::from_parts(parts).map(Some).map_err(|err| {
        reqsign_core::Error::request_invalid("failed to remove AWS query authentication")
            .with_source(err)
    })
}

fn previous_query_authentication_fields(query: &str) -> Result<Vec<usize>> {
    const NAMES: [&str; 9] = [
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
        "X-Amz-Signature",
        "X-Amz-Region-Set",
        X_AMZ_SECURITY_TOKEN_QUERY,
        X_AMZ_S3_SESSION_TOKEN_QUERY,
    ];
    let mut fields = [None; NAMES.len()];
    let mut repeated = [false; NAMES.len()];
    let mut last_index = 0;
    for (index, pair) in query.split('&').enumerate() {
        last_index = index;
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        let Ok(key) = percent_decode_str(key).decode_utf8() else {
            continue;
        };
        if let Some(slot) = NAMES.iter().position(|name| *name == key) {
            repeated[slot] |= fields[slot].replace((index, value)).is_some();
        }
    }
    let [
        Some((start, algorithm)),
        Some((credential_index, credential)),
        Some((date_index, date)),
        Some((expires_index, expires)),
        Some((signed_headers_index, _)),
        Some((signature_index, signature)),
        region_set,
        standard_token,
        express_token,
    ] = fields
    else {
        return Ok(Vec::new());
    };
    let (Ok(algorithm), Ok(credential)) = (
        percent_decode_str(algorithm).decode_utf8(),
        percent_decode_str(credential).decode_utf8(),
    ) else {
        return Ok(Vec::new());
    };
    if !matches!(algorithm.as_ref(), SIGV4_ALGORITHM | SIGV4A_ALGORITHM)
        || date.is_empty()
        || expires.is_empty()
        || signature.is_empty()
    {
        return Ok(Vec::new());
    }
    let Some(authentication) = AwsAuthentication::from_credential_scope(&algorithm, &credential)
    else {
        return Ok(Vec::new());
    };

    let region_set = if authentication == AwsAuthentication::SigV4a {
        let Some((index, _)) = region_set.filter(|(_, value)| !value.is_empty()) else {
            return Ok(Vec::new());
        };
        Some(index)
    } else {
        None
    };
    let standard_token = standard_token.map(|(index, _)| index);
    let express_token = express_token
        .filter(|_| authentication == AwsAuthentication::SigV4S3Express)
        .map(|(index, _)| index);

    // Reqsign appends a contiguous suffix ending in the signature. A matching
    // suffix lets us keep caller parameters that use optional auth names and
    // appear before that suffix. Other signers can order the fields differently.
    let optional_range = (expires_index + 1)..signed_headers_index;
    let optional_fields = [region_set, standard_token, express_token];
    let appended_suffix = [credential_index, date_index, expires_index]
        == [start + 1, start + 2, start + 3]
        && signed_headers_index > expires_index
        && signature_index == signed_headers_index + 1
        && signature_index == last_index
        && region_set.is_none_or(|index| optional_range.contains(&index))
        && optional_range
            .clone()
            .all(|index| optional_fields.contains(&Some(index)));
    let [standard_token, express_token] = [standard_token, express_token]
        .map(|token| token.filter(|index| !appended_suffix || optional_range.contains(index)));
    let owned_fields = [
        Some(start),
        Some(credential_index),
        Some(date_index),
        Some(expires_index),
        Some(signed_headers_index),
        Some(signature_index),
        region_set,
        standard_token,
        express_token,
    ];
    let ambiguous = !appended_suffix
        && owned_fields
            .iter()
            .zip(repeated)
            .any(|(field, repeated)| field.is_some() && repeated);
    if ambiguous || (standard_token.is_some() && express_token.is_some()) {
        return Err(reqsign_core::Error::request_invalid(
            "ambiguous fields in previous AWS query authentication",
        ));
    }
    Ok(owned_fields.into_iter().flatten().collect())
}

/// Service-selected options for the shared SigV4 request implementation.
///
/// SigV4 4.0.0 constructs this type with a struct literal. Additional options
/// belong in [`SigV4RequestOptions`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct SigV4SigningOptions<'a> {
    /// AWS signing service name.
    pub service: &'a str,
    /// AWS signing region.
    pub region: &'a str,
    /// Canonical URI percent-encoding mode.
    pub percent_encoding_mode: PercentEncodingMode,
    /// Whether the signing service selected the S3 Express CreateSession token.
    pub uses_s3_express_session_token: bool,
}

/// Options for header signing, presigning, and streaming request heads.
#[doc(hidden)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub struct SigV4RequestOptions<'a> {
    signing: SigV4SigningOptions<'a>,
    /// Canonical URI path normalization mode.
    pub uri_path_normalization_mode: UriPathNormalizationMode,
    /// Whether header signing generates a missing payload checksum header.
    pub payload_checksum_mode: PayloadChecksumMode,
    /// Whether the session token participates in the canonical request.
    pub session_token_mode: SessionTokenMode,
    /// Additional header names to exclude from canonicalization.
    pub excluded_headers: &'a [String],
}

impl<'a> SigV4RequestOptions<'a> {
    /// Create request options with the SigV4 4.0.0 defaults.
    pub fn new(signing: SigV4SigningOptions<'a>) -> Self {
        Self {
            signing,
            uri_path_normalization_mode: UriPathNormalizationMode::Disabled,
            payload_checksum_mode: PayloadChecksumMode::XAmzSha256,
            session_token_mode: SessionTokenMode::Include,
            excluded_headers: &[],
        }
    }
}

/// Validate a caller-supplied AWS presigned URL lifetime.
///
/// AWS query authentication writes `X-Amz-Expires` in whole seconds and accepts
/// values from 1 through 604800 (seven days).
#[doc(hidden)]
pub fn validate_presign_lifetime(expires_in: Option<Duration>) -> Result<()> {
    let Some(expires_in) = expires_in else {
        return Ok(());
    };

    let seconds = expires_in.as_secs();
    if seconds == 0 || seconds > MAX_PRESIGN_LIFETIME.as_secs() {
        return Err(reqsign_core::Error::request_invalid(
            "AWS SigV4 presigned URL lifetime must be between 1 and 604800 seconds",
        ));
    }

    Ok(())
}

/// Sign a wire-ready request with AWS Signature Version 4.
///
/// This entry point uses the request signing defaults from SigV4 4.0.0.
#[doc(hidden)]
pub fn sign_request_parts(
    provider: &dyn CryptoProvider,
    req: &mut Parts,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    options: SigV4SigningOptions<'_>,
) -> Result<()> {
    sign_request_parts_with_options(
        provider,
        req,
        credential,
        expires_in,
        now,
        SigV4RequestOptions::new(options),
    )
}

/// Sign a wire-ready request with the selected SigV4 request options.
///
/// `expires_in` selects query-string authentication and the signature deadline.
/// `None` selects header authentication with the standard operation headroom.
#[doc(hidden)]
pub fn sign_request_parts_with_options(
    provider: &dyn CryptoProvider,
    req: &mut Parts,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    options: SigV4RequestOptions<'_>,
) -> Result<()> {
    validate_sigv4_request(credential, expires_in, now)?;
    with_unsigned_uri(req, expires_in.is_some(), |candidate| {
        sign_sigv4(provider, candidate, credential, expires_in, now, options).map(drop)
    })
}

fn validate_sigv4_request(
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
) -> Result<()> {
    use reqsign_core::SigningCredential;

    let required_until = now.saturating_add(expires_in.unwrap_or(Duration::from_secs(10)));
    if !credential.is_valid_at(required_until) {
        return Err(reqsign_core::Error::credential_invalid(
            "credential expires before the requested signing operation deadline",
        ));
    }
    validate_presign_lifetime(expires_in)
}

struct SigV4RequestSignature {
    timestamp: String,
    scope: String,
    signing_key: [u8; 32],
    signature: String,
}

fn sign_sigv4(
    provider: &dyn CryptoProvider,
    req: &mut Parts,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    options: SigV4RequestOptions<'_>,
) -> Result<SigV4RequestSignature> {
    let signing = options.signing;
    let original_uri = req.uri.clone();
    let mut signed_req = SigningRequest::build(req)?;
    let payload_hash = req.extensions.get::<PayloadHash>();

    canonicalize_signing_headers_with_payload(
        &mut signed_req,
        credential,
        expires_in,
        now,
        signing.uses_s3_express_session_token,
        options.payload_checksum_mode,
        payload_hash,
    )?;
    let exclude_session_token = options.session_token_mode == SessionTokenMode::Exclude;
    let token_header_name = if signing.uses_s3_express_session_token {
        X_AMZ_S3_SESSION_TOKEN
    } else {
        X_AMZ_SECURITY_TOKEN
    };
    let signed_headers = signed_header_names(
        &signed_req,
        options.excluded_headers,
        exclude_session_token.then_some(token_header_name),
    );
    let authentication_query = sigv4_authentication_query_with_signed_headers(
        &signed_headers,
        credential,
        expires_in,
        now,
        signing.service,
        signing.region,
        signing.uses_s3_express_session_token,
    );
    let token_query_name = sigv4_session_token_query_name(signing.uses_s3_express_session_token);
    let canonical_query = canonicalize_signing_query(
        &signed_req,
        &authentication_query,
        exclude_session_token.then_some(token_query_name),
    )?;

    // build canonical request and string to sign.
    let creq = canonical_request_string_with_signed_headers(
        &signed_req,
        &canonical_query,
        signing.percent_encoding_mode,
        options.uri_path_normalization_mode,
        &signed_headers,
        payload_hash,
    )?;
    let encoded_req = reqsign_core::hash::hex_sha256(provider, creq.as_bytes())?;

    // Scope: "20220313/<region>/<service>/aws4_request"
    let scope = format!(
        "{}/{}/{}/aws4_request",
        now.format_date(),
        signing.region,
        signing.service
    );
    debug!("calculated scope: {scope}");

    // StringToSign:
    //
    // AWS4-HMAC-SHA256
    // 20220313T072004Z
    // 20220313/<region>/<service>/aws4_request
    // <hashed_canonical_request>
    let timestamp = now.format_iso8601();
    let string_to_sign = {
        let mut f = String::new();
        writeln!(f, "{SIGV4_ALGORITHM}").map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to write algorithm: {e}"))
        })?;
        writeln!(f, "{timestamp}").map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to write timestamp: {e}"))
        })?;
        writeln!(f, "{scope}")
            .map_err(|e| reqsign_core::Error::unexpected(format!("failed to write scope: {e}")))?;
        write!(f, "{encoded_req}").map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to write encoded request: {e}"))
        })?;
        f
    };
    debug!("calculated string to sign: {string_to_sign}");

    let signing_key = generate_signing_key(
        provider,
        &credential.secret_access_key,
        now,
        signing.region,
        signing.service,
    )?;
    let signature =
        reqsign_core::hash::hex_hmac_sha256(provider, &signing_key, string_to_sign.as_bytes())?;

    let final_uri = if expires_in.is_some() {
        let unsigned_uri = append_query_pairs(&original_uri, &authentication_query)?;
        Some(append_query_fragment(
            &unsigned_uri,
            &format!("X-Amz-Signature={signature}"),
        )?)
    } else {
        let mut authorization = HeaderValue::from_str(&format!(
            "{SIGV4_ALGORITHM} Credential={}/{}, SignedHeaders={}, Signature={}",
            credential.access_key_id,
            scope,
            signed_headers.join(";"),
            signature
        ))
        .map_err(|e| {
            reqsign_core::Error::unexpected(format!("failed to create authorization header: {e}"))
        })?;
        authorization.set_sensitive(true);

        signed_req
            .headers
            .insert(header::AUTHORIZATION, authorization);
        None
    };

    signed_req.apply(req)?;
    if let Some(uri) = final_uri {
        req.uri = uri;
    }
    Ok(SigV4RequestSignature {
        timestamp,
        scope,
        signing_key,
        signature,
    })
}

/// Add shared SigV4 headers and apply the service-selected session token choice.
#[doc(hidden)]
pub fn canonicalize_signing_headers(
    request: &mut SigningRequest,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    uses_s3_express_session_token: bool,
) -> Result<()> {
    canonicalize_signing_headers_with_payload(
        request,
        credential,
        expires_in,
        now,
        uses_s3_express_session_token,
        PayloadChecksumMode::XAmzSha256,
        None,
    )
}

fn canonicalize_signing_headers_with_payload(
    request: &mut SigningRequest,
    credential: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    uses_s3_express_session_token: bool,
    payload_checksum_mode: PayloadChecksumMode,
    payload_hash: Option<&PayloadHash>,
) -> Result<()> {
    canonicalize_headers_with_payload(
        request,
        credential,
        expires_in,
        now,
        payload_checksum_mode,
        payload_hash,
    )?;

    if !uses_s3_express_session_token || expires_in.is_some() || credential.session_token.is_none()
    {
        return Ok(());
    }

    // Shared canonicalization writes the standard header. S3 Express selects
    // its representation from the signing service, so move the same sensitive
    // header value before the canonical request is built.
    if let Some(value) = request.headers.remove(X_AMZ_SECURITY_TOKEN) {
        request.headers.insert(X_AMZ_S3_SESSION_TOKEN, value);
    }

    Ok(())
}

/// Build the SigV4 presigning query with the same header list as [`canonical_request_string`].
#[doc(hidden)]
pub fn sigv4_authentication_query(
    request: &SigningRequest,
    cred: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    service: &str,
    region: &str,
    uses_s3_express_session_token: bool,
) -> Vec<(String, String)> {
    sigv4_authentication_query_with_signed_headers(
        &request.header_name_to_vec_sorted(),
        cred,
        expires_in,
        now,
        service,
        region,
        uses_s3_express_session_token,
    )
}

fn sigv4_authentication_query_with_signed_headers(
    signed_headers: &[&str],
    cred: &Credential,
    expires_in: Option<Duration>,
    now: Timestamp,
    service: &str,
    region: &str,
    uses_s3_express_session_token: bool,
) -> Vec<(String, String)> {
    let mut query = Vec::new();
    if let Some(expire) = expires_in {
        query.push(("X-Amz-Algorithm".into(), SIGV4_ALGORITHM.into()));
        query.push((
            "X-Amz-Credential".into(),
            format!(
                "{}/{}/{}/{}/aws4_request",
                cred.access_key_id,
                now.format_date(),
                region,
                service
            ),
        ));
        query.push(("X-Amz-Date".into(), now.format_iso8601()));
        query.push(("X-Amz-Expires".into(), expire.as_secs().to_string()));
        query.push(("X-Amz-SignedHeaders".into(), signed_headers.join(";")));

        if let Some(token) = &cred.session_token {
            let name = sigv4_session_token_query_name(uses_s3_express_session_token);
            query.push((name.into(), token.into()));
        }
    }
    query
}

fn sigv4_session_token_query_name(uses_s3_express_session_token: bool) -> &'static str {
    if uses_s3_express_session_token {
        X_AMZ_S3_SESSION_TOKEN_QUERY
    } else {
        X_AMZ_SECURITY_TOKEN_QUERY
    }
}

/// Sign a string with the SigV4 key scoped to the date, region, and service.
#[doc(hidden)]
pub fn sigv4_signature(
    provider: &dyn CryptoProvider,
    secret: &str,
    time: Timestamp,
    region: &str,
    service: &str,
    string_to_sign: &str,
) -> Result<String> {
    let signing_key = generate_signing_key(provider, secret, time, region, service)?;
    reqsign_core::hash::hex_hmac_sha256(provider, &signing_key, string_to_sign.as_bytes())
}

fn generate_signing_key(
    provider: &dyn CryptoProvider,
    secret: &str,
    time: Timestamp,
    region: &str,
    service: &str,
) -> Result<[u8; 32]> {
    let secret = format!("AWS4{secret}");
    let sign_date = reqsign_core::hash::hmac_sha256(
        provider,
        secret.as_bytes(),
        time.format_date().as_bytes(),
    )?;
    let sign_region =
        reqsign_core::hash::hmac_sha256(provider, sign_date.as_slice(), region.as_bytes())?;
    let sign_service =
        reqsign_core::hash::hmac_sha256(provider, sign_region.as_slice(), service.as_bytes())?;
    reqsign_core::hash::hmac_sha256(provider, &sign_service, b"aws4_request")
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    #[test]
    fn canonical_headers_join_values_and_collapse_only_ascii_spaces() -> Result<()> {
        let mut parts = Request::get("https://example.com/")
            .header(header::HOST, "example.com")
            .header("x-meta", "  z   word  ")
            .header("x-meta", "   ")
            .header("x-meta", "  \ta   word\t  ")
            .header("x-meta", "")
            .body(())
            .expect("request must be valid")
            .into_parts()
            .0;
        let request = SigningRequest::build(&mut parts)?;

        assert_eq!(
            canonical_request_string(&request, &[])?,
            "GET\n/\n\nhost:example.com\nx-meta:z word,,\ta word\t,\n\nhost;x-meta\nUNSIGNED-PAYLOAD"
        );
        Ok(())
    }

    #[test]
    fn canonical_headers_treat_zero_padded_default_ports_as_default() -> Result<()> {
        let now = "2026-07-22T00:00:00Z".parse().expect("valid timestamp");
        for (uri, host) in [
            ("http://example.com:080/", "example.com"),
            ("https://[::1]:0443/", "[::1]"),
            ("https://[::1]:080/", "[::1]:080"),
        ] {
            let mut parts = Request::get(uri)
                .body(())
                .expect("valid URI")
                .into_parts()
                .0;
            let mut request = SigningRequest::build(&mut parts)?;
            canonicalize_headers(
                &mut request,
                &Credential::default(),
                Some(Duration::from_secs(60)),
                now,
            )?;
            assert_eq!(request.headers[header::HOST], host, "{uri}");
        }
        Ok(())
    }

    #[test]
    fn query_authentication_removal_preserves_raw_business_fields() -> Result<()> {
        let uri: Uri = concat!(
            "https://example.com/object?dup=%2f&%58-Amz-Algorithm=AWS4-HMAC-SHA256&flag&&",
            "X-Amz-Date=20251231T235959Z&X-Amz-Credential=fixture%2F20251231%2Ftest%2Fs3%2Faws4_request",
            "&X-Amz-Expires=60&X-Amz-SignedHeaders=host&X-Amz-Signature=fixture&dup=+&",
        )
        .parse()
        .unwrap();
        let unsigned = uri_without_query_authentication(&uri, true)?.unwrap();
        assert_eq!(unsigned.query(), Some("dup=%2f&flag&&dup=+&"));
        let signed = append_query_fragment(&unsigned, "X-Amz-Algorithm=AWS4-HMAC-SHA256")?;
        assert_eq!(
            signed.query(),
            Some("dup=%2f&flag&&dup=+&X-Amz-Algorithm=AWS4-HMAC-SHA256")
        );

        let uri: Uri = "https://example.com/object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Date=metadata&X-Amz-Signature=reference".parse().unwrap();
        assert!(uri_without_query_authentication(&uri, true)?.is_none());
        Ok(())
    }

    #[test]
    fn canonical_uri_encoding_modes() -> Result<()> {
        let cases = [
            ("/", "/", "/"),
            ("/a%25b", "/a%25b", "/a%2525b"),
            ("/a%2Fb", "/a%2Fb", "/a%252Fb"),
            ("/a%20b", "/a%20b", "/a%2520b"),
            ("/a%40b", "/a%40b", "/a%2540b"),
            ("/a%3Db", "/a%3Db", "/a%253Db"),
            ("/a@b=c", "/a%40b%3Dc", "/a%40b%3Dc"),
            ("/a%2fb%3d", "/a%2Fb%3D", "/a%252fb%253d"),
            ("/%7E/%41", "/~/A", "/%257E/%2541"),
            (
                "/%E4%B8%AD%E6%96%87",
                "/%E4%B8%AD%E6%96%87",
                "/%25E4%25B8%25AD%25E6%2596%2587",
            ),
            ("/a//./b/../c/", "/a//./b/../c/", "/a//./b/../c/"),
            ("/-._~AZaz09", "/-._~AZaz09", "/-._~AZaz09"),
        ];

        assert_eq!(PercentEncodingMode::default(), PercentEncodingMode::Single);
        for (wire_path, single, double) in cases {
            assert_eq!(canonical_uri(wire_path)?, single, "default: {wire_path}");
            assert_eq!(
                canonical_uri_with_encoding(wire_path, PercentEncodingMode::Single)?,
                single,
                "single: {wire_path}"
            );
            assert_eq!(
                canonical_uri_with_encoding(wire_path, PercentEncodingMode::Double)?,
                double,
                "double: {wire_path}"
            );
        }
        Ok(())
    }

    #[test]
    fn double_encoding_does_not_decode_non_utf8_escapes() -> Result<()> {
        for (wire_path, double) in [("/%FF", "/%25FF"), ("/%C3%28", "/%25C3%2528")] {
            assert!(canonical_uri(wire_path).is_err());
            assert!(canonical_uri_with_encoding(wire_path, PercentEncodingMode::Single).is_err());
            assert_eq!(
                canonical_uri_with_encoding(wire_path, PercentEncodingMode::Double)?,
                double
            );
        }
        Ok(())
    }

    #[test]
    fn encoding_changes_only_the_canonical_uri() -> Result<()> {
        let mut parts = Request::get("https://example.com/a%2Fb?key=%25")
            .header("x-amz-content-sha256", "UNSIGNED-PAYLOAD")
            .body(())
            .expect("request must be valid")
            .into_parts()
            .0;
        let original_uri = parts.uri.clone();
        let request = SigningRequest::build(&mut parts)?;
        let canonical_query = canonicalize_query(&request, &[]);
        let default = canonical_request_string(&request, &canonical_query)?;
        let single = canonical_request_string_with_encoding(
            &request,
            &canonical_query,
            PercentEncodingMode::Single,
        )?;
        let double = canonical_request_string_with_encoding(
            &request,
            &canonical_query,
            PercentEncodingMode::Double,
        )?;

        assert_eq!(default, single);
        assert_eq!(single.lines().nth(1), Some("/a%2Fb"));
        assert_eq!(double.lines().nth(1), Some("/a%252Fb"));
        assert_eq!(double, single.replacen("/a%2Fb", "/a%252Fb", 1));
        assert_eq!(request.path, "/a%2Fb");
        assert_eq!(parts.uri, original_uri);
        Ok(())
    }
}
