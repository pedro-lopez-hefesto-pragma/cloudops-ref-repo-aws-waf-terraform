# Ejemplo: despliegue prudente (Count primero) con rate limit por ruta, logging y asociación.
# Un Web ACL REGIONAL (API Gateway / ALB / Cognito) y uno CLOUDFRONT (global).
# El provider del Web ACL CLOUDFRONT debe estar en us-east-1.

module "waf" {
  source = "../../"

  providers = {
    aws.project = aws.principal
  }

  client      = "pragma"
  project     = "sopp"
  environment = "pdn"

  waf_config = {
    # ---------------------------------------------------------------- REGIONAL
    "regional" = {
      scope         = "REGIONAL"
      description   = "WAF regional (APIs, ALB, Cognito)"
      default_allow = true # no bloquea lo que ninguna regla bloquee

      rules = [
        {
          enabled  = true
          name     = "BlockKnownAttackerIPs"
          priority = 0
          allow    = false # Block (regla propia, no es grupo administrado)
          statement = {
            ip_set = {
              description = "IPs del atacante"
              addresses   = ["130.94.18.166/32", "192.159.101.230/32"]
            }
          }
        },
        {
          enabled  = true
          name     = "BlockArtexUserAgent"
          priority = 1
          allow    = false
          statement = {
            byte_match_statement = {
              positional_constraint = "CONTAINS"
              field_to_match        = { single_header = "user-agent" }
              search_string         = "artex"
              text_transformations  = ["LOWERCASE"]
            }
          }
        },
        {
          enabled  = true
          name     = "IpReputation"
          priority = 2
          count    = true # Count del grupo: calibrar antes de bloquear
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesAmazonIpReputationList"
              vendor_name = "AWS"
            }
          }
        },
        {
          enabled  = true
          name     = "KnownBadInputs"
          priority = 3
          count    = true
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesKnownBadInputsRuleSet"
              vendor_name = "AWS"
            }
          }
        },
        {
          enabled  = true
          name     = "CommonRuleSet"
          priority = 4
          allow    = false # el grupo bloquea, salvo las reglas que pasamos a Count
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesCommonRuleSet"
              vendor_name = "AWS"
              rule_action_override = [
                { name = "EC2MetaDataSSRF_BODY", action_to_use = { count = true } },
                { name = "EC2MetaDataSSRF_QUERYARGUMENTS", action_to_use = { count = true } },
                { name = "GenericRFI_QUERYARGUMENTS", action_to_use = { count = true } },
                { name = "SizeRestrictions_BODY", action_to_use = { count = true } },
              ]
            }
          }
        },
        {
          # Rate limit por ruta, en Count mientras se calibra.
          enabled  = true
          name     = "RateLimitAuthRoutes"
          priority = 5
          count    = true
          statement = {
            rate_based_statement = {
              limit                      = 20
              evaluation_window_sec      = 300
              scope_down_uri_starts_with = ["/auth/", "/token-service/oauth-registration"]
              # Si hay un proxy/CloudFront delante, descomentar para contar por la IP real:
              # forwarded_ip_config = { header_name = "X-Forwarded-For", fallback_behavior = "MATCH" }
            }
          }
        },
        {
          # Rate limit general. Si no hay forma de usar Count, empezar con un límite alto.
          enabled  = true
          name     = "RateLimitGeneral"
          priority = 6
          count    = true
          statement = {
            rate_based_statement = {
              limit                 = 2000
              evaluation_window_sec = 300
            }
          }
        },
      ]

      logging = {
        log_destination_arn = "arn:aws:logs:us-east-1:111111111111:log-group:aws-waf-logs-pragma-sopp-pdn-regional" # sin ":*"
        redacted_headers    = ["authorization", "cookie"]
      }

      # Solo recursos REGIONALES. Clave = etiqueta estática, valor = ARN.
      associations = {
        # api_hub = "arn:aws:apigateway:us-east-1::/restapis/<api-id>/stages/v1"
      }
    }

    # -------------------------------------------------------------- CLOUDFRONT
    "global" = {
      scope         = "CLOUDFRONT"
      description   = "WAF global (CloudFront)"
      default_allow = true

      rules = [
        {
          enabled  = true
          name     = "BlockKnownAttackerIPs"
          priority = 0
          allow    = false
          statement = {
            ip_set = {
              description = "IPs del atacante"
              addresses   = ["130.94.18.166/32", "192.159.101.230/32"]
            }
          }
        },
        {
          enabled  = true
          name     = "IpReputation"
          priority = 1
          count    = true
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesAmazonIpReputationList"
              vendor_name = "AWS"
            }
          }
        },
      ]
      # CloudFront se asocia con 'web_acl_id' en la distribución (módulo de CloudFront),
      # usando module.waf.waf_info["global"].waf_arn
    }
  }
}
