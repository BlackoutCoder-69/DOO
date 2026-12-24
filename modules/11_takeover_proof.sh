#!/usr/bin/env bash
# Module 11: Takeover proof bundle generation (read-only evidence collection)
run() {
  local tk_tsv=""
  for d in "$STAGES_DIR"/10_*/; do
    [ -f "$d/merged_candidates.tsv" ] && tk_tsv="$d/merged_candidates.tsv"
  done
  [ -z "$tk_tsv" ] && tk_tsv="$STAGES_DIR/10_merge_takeover/merged_candidates.tsv"

  local proof_dir="$SDIR/proofs"
  mkdir -p "$proof_dir"
  [ ! -s "$tk_tsv" ] && { warn "no candidates to prove"; return 0; }

  local bundles=0
  while IFS=$'\t' read -r sub vector provider confidence source evidence; do
    [ "$sub" = "subdomain" ] && continue
    [ -z "$sub" ] && continue
    case "$confidence" in
      CONFIRMED|POTENTIAL) ;;
      *) continue ;;
    esac

    local safe_sub
    safe_sub=$(safe_name "$sub")
    local pdir="$proof_dir/$safe_sub"
    mkdir -p "$pdir"

    # DNS trace
    {
      echo "# DNS trace for $sub ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
      echo "## CNAME"; dig +short CNAME "$sub" 2>/dev/null
      echo "## A";     dig +short A "$sub" 2>/dev/null
      echo "## AAAA";  dig +short AAAA "$sub" 2>/dev/null
      echo "## NS";    dig +short NS "$sub" 2>/dev/null
      echo "## TXT";   dig +short TXT "$sub" 2>/dev/null
      echo "## MX";    dig +short MX "$sub" 2>/dev/null
      echo "## SOA";   dig +short SOA "$sub" 2>/dev/null
      echo "## SRV";   dig +short SRV "_sip._tcp.$sub" 2>/dev/null
    } > "$pdir/dns_trace.txt"

    # HTTP response
    curl -sL --max-time 20 -D "$pdir/response_headers.txt" \
         -o "$pdir/response_body.html" "https://$sub" 2>/dev/null || \
    curl -sL --max-time 20 -D "$pdir/response_headers.txt" \
         -o "$pdir/response_body.html" "http://$sub" 2>/dev/null || \
    echo "(no HTTP response)" > "$pdir/response_body.html"
    head -c 20480 "$pdir/response_body.html" > "$pdir/body.tmp" && \
      mv "$pdir/body.tmp" "$pdir/response_body.html"

    # TLS cert
    if have openssl; then
      timeout 10 bash -c "echo | openssl s_client -connect ${sub}:443 -servername ${sub} 2>/dev/null \
        | openssl x509 -noout -subject -issuer -dates -ext subjectAltName" \
        > "$pdir/tls_cert.txt" 2>/dev/null || echo "(no TLS)" > "$pdir/tls_cert.txt"
    fi

    # body hash
    local sha=""
    have sha256sum && sha=$(sha256sum "$pdir/response_body.html" | awk '{print $1}')

    # PROOF.md
    {
      echo "# Takeover Proof — $sub"
      echo
      echo "> **Confidence:** \`$confidence\`  "
      echo "> **Vector:** \`$vector\`  "
      echo "> **Provider:** \`$provider\`  "
      echo "> **Source engine:** \`$source\`  "
      echo "> **Generated:** $(date -u +%Y-%m-%dT%H:%M:%SZ)  "
      echo "> **Engine:** doo v${VERSION:-2.0}"
      echo
      echo "## Summary"
      echo "| Field | Value |"
      echo "|---|---|"
      echo "| Subdomain | \`$sub\` |"
      echo "| Vector | $vector |"
      echo "| Provider | $provider |"
      echo "| Confidence | **$confidence** |"
      echo "| Source | $source |"
      echo "| Body SHA-256 | \`$sha\` |"
      echo
      echo "## Evidence files"
      echo "- \`dns_trace.txt\` — full DNS record trace"
      echo "- \`response_headers.txt\` — HTTP response headers"
      echo "- \`response_body.html\` — first 20 KB (SHA-256 above)"
      echo "- \`tls_cert.txt\` — TLS certificate details"
      echo
      echo "## Claim instructions (AUTHORIZED TESTING ONLY)"
      echo "> Only proceed with written authorization from the domain owner."
      echo
      case "$vector" in
        CNAME)
          case "$provider" in
            *s3*|*S3*)        echo "S3: \`aws s3 mb s3://<bucket>\` + enable website hosting" ;;
            *github*)         echo "GitHub Pages: create repo, enable Pages, add CNAME file" ;;
            *heroku*)         echo "Heroku: \`heroku create <app>\` + \`heroku domains:add $sub\`" ;;
            *netlify*)        echo "Netlify: create site, add custom domain" ;;
            *vercel*)         echo "Vercel: \`vercel domains add $sub\`" ;;
            *azurewebsites*)  echo "Azure: create App Service with matching name" ;;
            *cloudfront*)     echo "CloudFront: create distribution with matching CNAME" ;;
            *shopify*)        echo "Shopify: create store, add custom domain" ;;
            *wordpress*)      echo "WordPress: add domain to wp-admin" ;;
            *)                echo "Manual: consult provider docs for claiming the resource" ;;
          esac ;;
        NS)   echo "NS delegation takeover: register the expired NS domain or create DNS zone." ;;
        A|AR) echo "Stale A record: check if the IP is reclaimable on the cloud provider." ;;
        AXFR) echo "AXFR: **Do not proceed** — report zone transfer exposure to owner." ;;
        MAIL|SPF|MX) echo "Email takeover: register the expired domain in SPF/MX target." ;;
        SRV)  echo "SRV takeover: register the expired domain in SRV target." ;;
        *)    echo "Manual verification required." ;;
      esac
      echo
      echo "## Cleanup"
      echo "Remove the claimed resource immediately after capturing evidence."
    } > "$pdir/PROOF.md"

    bundles=$((bundles + 1))
    ok "proof: $pdir/ ($confidence, $vector, $provider)"
  done < "$tk_tsv"

  # INDEX.md
  {
    echo "# Takeover Proof Index"
    echo
    echo "Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo
    echo "| Subdomain | Vector | Provider | Confidence | Source | Proof |"
    echo "|---|---|---|---|---|---|"
    while IFS=$'\t' read -r sub vector provider confidence source evidence; do
      [ "$sub" = "subdomain" ] && continue
      case "$confidence" in
        CONFIRMED|POTENTIAL)
          local safe_sub
          safe_sub=$(safe_name "$sub")
          echo "| \`$sub\` | $vector | $provider | **$confidence** | $source | [\`PROOF.md\`]($safe_sub/PROOF.md) |"
          ;;
      esac
    done < "$tk_tsv"
  } > "$proof_dir/INDEX.md"

  ok "takeover proofs: $bundles bundles"
}
