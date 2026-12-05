# AWS WAF Terraform Module

This Terraform module deploys AWS Web Application Firewall (WAF) resources to protect your web applications from common web exploits and attacks.

## Architecture

![AWS WAF Architecture](./docs/images/waf-architecture.svg)

## Features

- Creates AWS WAF Web ACLs with customizable rules
- Supports multiple rule types:
  - AWS Managed Rules
  - IP Set Rules
  - Geo-matching Rules
  - Rate-based Rules
  - SQL Injection Protection
  - Regex Pattern Matching
  - Byte Matching
- Configurable default actions (allow/block)
- CloudWatch metrics integration
- Tagging support

## Usage

```hcl
module "waf" {
  source  = "git::https://github.com/somospragma/cloudops-ref-repo-aws-waf-terraform.git?ref=v1.0.0"
  providers = {
    aws.project = aws.principal
  }

  client      = "pragma"
  project     = "api"
  environment = "dev"

  # waf_config es un map: la clave identifica la aplicación
  waf_config = {
    "payment-api" = {
      scope         = "REGIONAL"
      description   = "WAF for Payment API"
      default_allow = false

      rules = [
        {
          enabled  = true
          name     = "AWSManagedRulesCommonRuleSet"
          priority = 0
          allow    = false
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesCommonRuleSet"
              vendor_name = "AWS"
            }
          }
          cloudwatch_metrics_enabled = true
          sampled_requests_enabled   = true
        },
        {
          enabled  = true
          name     = "AllowOfficeIPs"
          priority = 1
          allow    = true
          statement = {
            ip_set = {
              description        = "IPs corporativas permitidas"
              ip_address_version = "IPV4"
              addresses          = ["203.0.113.0/24", "198.51.100.10/32"]
            }
          }
          cloudwatch_metrics_enabled = true
          sampled_requests_enabled   = true
        },
        {
          enabled  = true
          name     = "GeoBlockRule"
          priority = 2
          allow    = false
          statement = {
            geo_match_statement = {
              country_codes = ["RU", "CN", "IR"]
            }
          }
          cloudwatch_metrics_enabled = true
          sampled_requests_enabled   = true
        }
      ]

      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
    }
  }
}
```

## New options (v1.1.0 - backward compatible)

All new inputs are optional and default to the previous behaviour, so configurations written for v1.0.x produce no plan diff.

| Option | Where | Purpose |
|---|---|---|
| `count = true` | rule | Rule only counts (no block/allow). On managed groups it leaves the group in Count. |
| `forwarded_ip_config` | `ip_set`, `rate_based_statement` | Evaluate the client IP from a header (e.g. `X-Forwarded-For`) when a proxy sits in front. |
| `scope_down_uri_starts_with` | `rate_based_statement` | Rate-limit only requests whose path starts with any of the prefixes (e.g. `["/auth/"]`). |
| `logging` | Web ACL | Creates the logging configuration. Destination name must start with `aws-waf-logs-`; header fields are redacted (`authorization`, `cookie` by default). |
| `associations` | Web ACL (REGIONAL only) | Map `label => ARN` of API Gateway stage, ALB or Cognito user pool. CloudFront uses `web_acl_id` in the distribution instead. |

Notes:
- In own rules (IP set, rate, byte match), `allow = true` means **ALLOW** (terminating, skips later rules). Use `count = true` for "observe only".
- A resource can have a single Web ACL: do not associate the same resource from another module.
- Rate rules: `limit >= 10`, `evaluation_window_sec` in `60, 120, 300, 600`.
- See `examples/count-rate-logging-association`.

## New options (v1.3.0 - backward compatible)

All new inputs are optional and default to the previous behaviour, so configurations written for v1.1.x produce no plan diff.

| Option | Where | Purpose |
|---|---|---|
| `regex_match_statement` | rule `statement` | Inline regex match (`regex_string`, `field_to_match`, `text_transformations`) without creating a Regex Pattern Set. |
| `and_statement`, `or_statement` | rule `statement` | `statements` list (at least 2). Each child is a `byte_match_statement`, a `regex_match_statement` or a `not_statement` of one of them. |
| `not_statement` | rule `statement` | Negates one `byte_match_statement` or `regex_match_statement`. |
| `scope_down_statement` | `rate_based_statement` | Same statements as above (`byte_match`, `regex_match`, `not`, `and`, `or`) to limit what the rate rule counts. Cannot be combined with `scope_down_uri_starts_with`, and needs `limit > 0`. |
| `field_to_match` of `byte_match_statement` | rule `statement` | Besides `single_header`, now accepts `method`, `uri_path` or `query_string` (`true`). |

`field_to_match` (byte match and regex match) must define exactly one of `single_header`, `method`, `uri_path`, `query_string`.

Notes:
- A rule has a single statement: `regex_match_statement`, `and_statement`, `or_statement` and `not_statement` cannot be combined with another statement type in the same rule.
- Nesting is limited to two logical levels (`and`/`or` containing `not`), which is the limit the provider accepts inside a rate-based `scope_down_statement`.
- Invalid combinations are rejected with a precondition on the Web ACL (`locals.tf`) instead of being dropped silently.
- `text_transformations` of the new statements default to `["NONE"]`; priorities follow the list order starting at 0.

Example:

```hcl
statement = {
  and_statement = {
    statements = [
      { byte_match_statement = { positional_constraint = "STARTS_WITH", search_string = "/api", field_to_match = { uri_path = true } } },
      { not_statement = { statement = { regex_match_statement = { regex_string = "^Mozilla", field_to_match = { single_header = "user-agent" } } } } },
    ]
  }
}
```

## Deployment Flow

1. **Plan & Prepare**
   - Define WAF configuration requirements
   - Identify applications to protect
   - Determine rule types needed

2. **Configure Module**
   - Set module variables
   - Define WAF configurations
   - Configure rules with appropriate statements

3. **Deploy Resources**
   - Run `terraform init` to initialize the module
   - Run `terraform plan` to preview changes
   - Run `terraform apply` to deploy WAF resources

4. **Validate & Test**
   - Verify WAF deployment in AWS Console
   - Test rule functionality
   - Monitor CloudWatch metrics

5. **Maintain & Update**
   - Update rules as needed
   - Monitor for false positives
   - Adjust rate limits based on traffic patterns

## Input Parameters

| Name | Description | Type | Required | Default |
|------|-------------|------|----------|---------|
| client | Client name for resource naming | string | yes | - |
| project | Project name for resource naming (3-15 chars) | string | yes | - |
| environment | Deployment environment (dev, qa, pdn, prod) | string | yes | - |
| waf_config | Map of WAF configurations, keyed by application identifier | map(object) | yes | - |

### WAF Configuration Object

Each entry in the `waf_config` map is keyed by the application identifier (used in resource naming and tags).

| Name | Description | Type | Required | Default |
|------|-------------|------|----------|---------|
| scope | WAF scope (REGIONAL or CLOUDFRONT) | string | yes | - |
| description | WAF description | string | yes | - |
| default_allow | Whether to allow by default | bool | yes | - |
| rules | List of WAF rules | list(object) | yes | - |
| cloudwatch_metrics_enabled | Enable CloudWatch metrics | bool | yes | - |
| sampled_requests_enabled | Enable sampled requests | bool | yes | - |

### Rule Object

| Name | Description | Type | Required | Default |
|------|-------------|------|----------|---------|
| enabled | Whether the rule is enabled | bool | no | true |
| name | Rule name | string | yes | - |
| priority | Rule priority (lower number = higher priority) | number | yes | - |
| allow | Whether to allow matching requests | bool | yes | - |
| statement | Rule statement configuration | object | yes | - |
| cloudwatch_metrics_enabled | Enable CloudWatch metrics for this rule | bool | yes | - |
| sampled_requests_enabled | Enable sampled requests for this rule | bool | yes | - |

### Statement Types

The module supports the following statement types:

1. **IP Set Statement**
   ```hcl
   statement = {
     ip_set = {
       description        = "Allowed IPs"
       ip_address_version = "IPV4"
       addresses          = ["203.0.113.0/24", "198.51.100.10/32"]
     }
   }
   ```

   | Field | Description | Type | Required | Default |
   |-------|-------------|------|----------|---------|
   | description | IP set description | string | no | `""` |
   | ip_address_version | IP version (IPV4 or IPV6). Must match the CIDRs in `addresses` | string | no | IPV4 |
   | addresses | List of CIDRs to include in the IP set (e.g. `["203.0.113.0/24"]`). The statement is only created when this list is non-empty | list(string) | no | `[]` |

   > **Scope:** The IP set inherits its scope from the parent Web ACL (`scope` of the `waf_config` entry). You do **not** set it inside `ip_set`. Referencing an IP set whose scope differs from the Web ACL causes AWS to reject the update with `WAFInvalidParameterException: The ARN isn't valid` (field `RESOURCE_ARN`).

   > **Note:** A rule with `allow = true` referencing an IP set only allows the requests that match those IPs; the rest keep being evaluated or fall through to the Web ACL `default_action`. For a strict allowlist, combine it with `default_allow = false`.

2. **Managed Rule Group Statement**
   ```hcl
   statement = {
     managed_rule_group_statement = {
       rule_name   = "AWSManagedRulesCommonRuleSet"
       vendor_name = "AWS"
       rule_action_override = [
         {
           name = "SizeRestrictions_QUERYSTRING"
           action_to_use = {
             count = true
             allow = false
             block = false
           }
         },
         {
           name = "NoUserAgent_HEADER"
           action_to_use = {
             count = true
             allow = false
             block = false
           }
         }
       ]
     }
   }
   ```

3. **SQL Injection Match Statement**
   ```hcl
   statement = {
     sqli_match_statement = {
       all_query_match = true
       text_transformations = ["URL_DECODE", "HTML_ENTITY_DECODE"]
     }
   }
   ```

4. **Geo Match Statement**
   ```hcl
   statement = {
     geo_match_statement = {
       country_codes = ["RU", "CN", "IR"]
     }
   }
   ```

5. **Rate Based Statement**
   ```hcl
   statement = {
     rate_based_statement = {
       limit = 1000
       evaluation_window_sec = 300
       aggregate_key_type = "IP"
     }
   }
   ```

6. **Byte Match Statement**
   ```hcl
   statement = {
     byte_match_statement = {
       positional_constraint = "CONTAINS"
       field_to_match = {
         single_header = "user-agent"
       }
       search_string = "BadBot"
       text_transformations = ["NONE"]
     }
   }
   ```

7. **Regex Pattern Statement**
   ```hcl
   statement = {
     regex_pattern = {
       regex_strings = [".*malicious.*", ".*suspicious.*"]
       text_transformations = ["NONE"]
     }
   }
   ```

## Output Values

| Name | Description |
|------|-------------|
| waf_info | Map of WAF ARNs by application |

## Examples

- [Basic WAF Configuration](./examples/basic/README.md)
- [Advanced WAF Configuration](./examples/advanced/README.md)

## Requirements

| Name | Version |
|------|---------|
| terraform | >= 1.0.0 |
| aws | >= 4.0.0 |

## License

This module is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.