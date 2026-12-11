use chrono::{DateTime, Utc};

pub fn generate_aws_headers_and_body(
    datetime: &DateTime<Utc>,
    endpoint: &str,
    aws_id: &str,
    aws_secret: &str,
) -> (String, reqwest::header::HeaderMap) {
    let mut headers = reqwest::header::HeaderMap::new();
    let datetime_str = datetime.format("%Y%m%dT%H%M%SZ").to_string();
    headers.insert("X-Amz-Date", datetime_str.parse().unwrap());
    headers.insert("Accept-Encoding", "identity".parse().unwrap());
    headers.insert(
        "Content-Type",
        "application/x-www-form-urlencoded; charset=utf-8"
            .parse()
            .unwrap(),
    );
    // The signature covers the host header, so it must name the host the
    // request is sent to.
    headers.insert("host", host_header(endpoint).parse().unwrap());

    let body = "Action=GetCallerIdentity&Version=2011-06-15".to_string();
    let s = aws_sign_v4::AwsSign::new(
        "POST",
        endpoint,
        datetime,
        &headers,
        "us-east-1", // default region
        aws_id,
        aws_secret,
        "sts",
        body.as_str(),
    );
    let signature = s.sign();
    headers.insert(reqwest::header::AUTHORIZATION, signature.parse().unwrap());

    (body, headers)
}

/// Returns the host header that reqwest sends for `endpoint`: the host, and
/// the port when the URL names one other than its scheme's default.
fn host_header(endpoint: &str) -> String {
    let Ok(url) = reqwest::Url::parse(endpoint) else {
        return String::new();
    };
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_host_header_names_the_endpoint() {
        let datetime = chrono::Utc::now();
        for (endpoint, want) in [
            ("https://sts.amazonaws.com", "sts.amazonaws.com"),
            ("https://sts.amazonaws.com/", "sts.amazonaws.com"),
            ("https://sts.amazonaws.com:443/", "sts.amazonaws.com"),
            (
                "https://sts.us-east-1.amazonaws.com",
                "sts.us-east-1.amazonaws.com",
            ),
            ("http://127.0.0.1:8080/", "127.0.0.1:8080"),
        ] {
            let (_, headers) = generate_aws_headers_and_body(
                &datetime,
                endpoint,
                "AKIAYYB64AB3GAW3WH79",
                "uYd/WrqSWR6m7rkYsjqGnD3QsmO7hQjDFXPQHMVy",
            );
            assert_eq!(
                headers.get("host").unwrap(),
                want,
                "host header for endpoint {endpoint}"
            );
            let authorization = headers.get("authorization").unwrap().to_str().unwrap();
            let signed = authorization
                .split("SignedHeaders=")
                .nth(1)
                .and_then(|s| s.split(',').next())
                .unwrap_or_default();
            assert!(
                signed.split(';').any(|h| h == "host"),
                "authorization for endpoint {endpoint} leaves out the host header: {authorization}"
            );
        }
    }
}
