# Ejemplo: IP set externo, redacción de query string / URI path, scope-down configurable y tags adicionales.

module "waf" {
  source = "../../"

  providers = {
    aws.project = aws.principal
  }

  client      = "pragma"
  project     = "sopp"
  environment = "pdn"

  waf_config = {
    "regional" = {
      scope         = "REGIONAL"
      description   = "WAF regional con IP set externo"
      default_allow = true

      rules = [
        {
          enabled  = true
          name     = "BlockExternalIpSet"
          priority = 0
          allow    = false
          statement = {
            ip_set = {
              # IP set creado fuera del módulo: no se crea ninguno aquí.
              arn = "arn:aws:wafv2:us-east-1:111111111111:regional/ipset/external-blocklist/00000000-0000-0000-0000-000000000000"
            }
          }
        },
        {
          enabled  = true
          name     = "RateLimitApiRoutes"
          priority = 1
          count    = true
          statement = {
            rate_based_statement = {
              limit                            = 100
              scope_down_uri_starts_with       = ["/api/"]
              scope_down_positional_constraint = "CONTAINS"
            }
          }
        },
      ]

      logging = {
        log_destination_arn = "arn:aws:logs:us-east-1:111111111111:log-group:aws-waf-logs-pragma-sopp-pdn-regional"
        redacted_headers    = ["authorization", "cookie"]
        redact_query_string = true
        redact_uri_path     = true
      }

      additional_tags = {
        cost_center = "creci"
      }
    }
  }
}

provider "aws" {
  alias  = "principal"
  region = "us-east-1"
}

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">=5.96.0"
    }
  }
}
