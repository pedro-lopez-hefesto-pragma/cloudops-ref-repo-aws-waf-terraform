# Retrocompatibilidad: configuración que usa TODO lo que el módulo ya soportaba en v1.1.0
# (managed, ip set, geo, rate, sqli, byte match, regex pattern, logging, asociación) sin ninguna opción nueva.
# Los valores esperados son literales calculados leyendo main.tf de upstream/main (v1.1.0): este mismo archivo
# debe pasar idéntico contra upstream/main y contra esta rama.
# Nota: el provider rechaza description vacía en un IP set (1-256), por eso cada IP set de prueba la define.
# Se usa command = apply con mock_provider (sin AWS) para que los ARN computados sean conocidos.

mock_provider "aws" {
  alias = "project"

  # ARN válidos para los atributos computados (el provider valida el formato de ARN al referenciarlos).
  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/22222222-2222-2222-2222-222222222222" }
  }
  mock_resource "aws_wafv2_regex_pattern_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/demo/33333333-3333-3333-3333-333333333333" }
  }
}

override_resource {
  target = aws_wafv2_ip_set.ip_set["api-block-ips"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/00000001-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_ip_set.ip_set["api-allow-v6"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/00000002-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_ip_set.ip_set["api-disabled-ips"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/00000003-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/regexpatternset/demo/00000004-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_web_acl.waf["api"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/00000005-0000-0000-0000-000000000000" }
}
override_resource {
  target = aws_wafv2_web_acl.waf["edge"]
  values = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/00000006-0000-0000-0000-000000000000" }
}

variables {
  client      = "acme"
  project     = "demo"
  environment = "dev"
  waf_config = {
    "api" = {
      scope         = "REGIONAL"
      description   = "WAF api demo"
      default_allow = true
      rules = [
        {
          enabled   = true
          name      = "block-ips"
          priority  = 0
          statement = { ip_set = { description = "bloqueadas", addresses = ["203.0.113.0/24", "198.51.100.10/32"] } }
        },
        {
          enabled   = true
          name      = "allow-v6"
          priority  = 1
          allow     = true
          statement = { ip_set = { description = "v6 permitidas", ip_address_version = "IPV6", addresses = ["2001:db8::/32"] } }
        },
        {
          enabled   = true
          name      = "geo"
          priority  = 2
          statement = { geo_match_statement = { country_codes = ["RU", "CN"] } }
        },
        {
          enabled  = true
          name     = "managed-common"
          priority = 3
          statement = {
            managed_rule_group_statement = {
              rule_name   = "AWSManagedRulesCommonRuleSet"
              vendor_name = "AWS"
              rule_action_override = [
                { name = "SizeRestrictions_BODY", action_to_use = { count = true } },
              ]
            }
          }
        },
        {
          enabled  = true
          name     = "managed-count"
          priority = 4
          count    = true
          statement = {
            managed_rule_group_statement = { rule_name = "AWSManagedRulesAmazonIpReputationList", vendor_name = "AWS" }
          }
        },
        {
          enabled  = true
          name     = "sqli"
          priority = 5
          statement = {
            sqli_match_statement = { all_query_match = true, text_transformations = ["URL_DECODE", "HTML_ENTITY_DECODE"] }
          }
        },
        {
          enabled  = true
          name     = "rate-prefixes"
          priority = 6
          statement = {
            rate_based_statement = {
              limit                      = 100
              evaluation_window_sec      = 60
              forwarded_ip_config        = {}
              scope_down_uri_starts_with = ["/auth/", "/token"]
            }
          }
        },
        {
          enabled  = true
          name     = "rate-one-prefix"
          priority = 7
          count    = true
          statement = {
            rate_based_statement = { limit = 50, scope_down_uri_starts_with = ["/login"] }
          }
        },
        {
          enabled  = true
          name     = "rate-plain"
          priority = 8
          statement = {
            rate_based_statement = { limit = 2000 }
          }
        },
        {
          enabled  = true
          name     = "bad-bot"
          priority = 9
          statement = {
            byte_match_statement = {
              positional_constraint = "CONTAINS"
              field_to_match        = { single_header = "user-agent" }
              search_string         = "BadBot"
              text_transformations  = ["LOWERCASE", "NONE"]
            }
          }
        },
        {
          enabled  = true
          name     = "regex-admin"
          priority = 10
          statement = {
            regex_pattern = { regex_strings = ["^/admin.*", "^/debug.*"], text_transformations = ["NONE"] }
          }
        },
        {
          # enabled por defecto = false: no debe aparecer en el ACL, y su IP set sí se crea (ciclo de vida independiente).
          name      = "disabled-ips"
          priority  = 11
          statement = { ip_set = { description = "deshabilitada", addresses = ["192.0.2.1/32"] } }
        },
        {
          enabled                    = true
          name                       = "no-metrics"
          priority                   = 12
          statement                  = { geo_match_statement = { country_codes = ["KP"] } }
          cloudwatch_metrics_enabled = false
          sampled_requests_enabled   = false
        },
      ]
      logging = {
        log_destination_arn = "arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-demo"
      }
      associations = {
        stage = "arn:aws:apigateway:us-east-1::/restapis/abc123/stages/v1"
      }
    }
    "edge" = {
      scope                      = "CLOUDFRONT"
      description                = "WAF edge demo"
      default_allow              = false
      cloudwatch_metrics_enabled = false
      sampled_requests_enabled   = false
      rules = [
        { enabled = true, name = "geo-edge", priority = 0, statement = { geo_match_statement = { country_codes = ["RU"] } } },
      ]
    }
  }
}

run "claves_y_nombres_fisicos" {
  command = apply

  assert {
    condition     = sort(keys(aws_wafv2_web_acl.waf)) == tolist(["api", "edge"])
    error_message = "Cambiaron las claves for_each de los Web ACL"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["api"].name == "acme-demo-dev-waf-api" && aws_wafv2_web_acl.waf["edge"].name == "acme-demo-dev-waf-edge"
    error_message = "Cambió el nombre físico del Web ACL"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["api"].scope == "REGIONAL" && aws_wafv2_web_acl.waf["edge"].scope == "CLOUDFRONT"
    error_message = "Cambió el scope"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["api"].tags == tomap({ name = "acme-demo-dev-waf-api", application = "api" })
    error_message = "Cambiaron los tags del Web ACL"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["api"].visibility_config[0].metric_name == "acme-demo-dev-waf-log-api" && aws_wafv2_web_acl.waf["api"].visibility_config[0].cloudwatch_metrics_enabled == true && aws_wafv2_web_acl.waf["api"].visibility_config[0].sampled_requests_enabled == true
    error_message = "Cambió el visibility_config del Web ACL"
  }
  assert {
    condition     = aws_wafv2_web_acl.waf["edge"].visibility_config[0].metric_name == "acme-demo-dev-waf-log-edge" && aws_wafv2_web_acl.waf["edge"].visibility_config[0].cloudwatch_metrics_enabled == false
    error_message = "Cambió el visibility_config del Web ACL edge"
  }
  assert {
    condition     = length(aws_wafv2_web_acl.waf["api"].default_action[0].allow) == 1 && length(aws_wafv2_web_acl.waf["api"].default_action[0].block) == 0
    error_message = "Cambió la acción por defecto (default_allow = true)"
  }
  assert {
    condition     = length(aws_wafv2_web_acl.waf["edge"].default_action[0].block) == 1 && length(aws_wafv2_web_acl.waf["edge"].default_action[0].allow) == 0
    error_message = "Cambió la acción por defecto (default_allow = false)"
  }
}

run "reglas_habilitadas_y_metricas" {
  command = apply

  assert {
    condition     = sort([for r in aws_wafv2_web_acl.waf["api"].rule : r.name]) == sort(["block-ips", "allow-v6", "geo", "managed-common", "managed-count", "sqli", "rate-prefixes", "rate-one-prefix", "rate-plain", "bad-bot", "regex-admin", "no-metrics"])
    error_message = "El conjunto de reglas habilitadas cambió (disabled-ips no debe estar)"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.priority if r.name == "bad-bot"][0] == 9
    error_message = "Cambió la prioridad"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].metric_name if r.name == "block-ips"][0] == "acme-demo-dev-rule-log-block-ips"
    error_message = "Cambió el metric_name por defecto de la regla"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].cloudwatch_metrics_enabled == true && r.visibility_config[0].sampled_requests_enabled == true if r.name == "block-ips"][0]
    error_message = "Cambiaron los flags de visibilidad por defecto de la regla"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.visibility_config[0].cloudwatch_metrics_enabled == false && r.visibility_config[0].sampled_requests_enabled == false && r.visibility_config[0].metric_name == "acme-demo-dev-rule-log-no-metrics" if r.name == "no-metrics"][0]
    error_message = "Cambió la visibilidad de una regla con métricas desactivadas"
  }
}

run "acciones_de_regla" {
  command = apply

  # Regla propia: block por defecto, allow si allow = true, count si count = true. Sin override_action.
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.action[0].block) == 1 && length(r.action[0].allow) == 0 && length(r.action[0].count) == 0 && length(r.override_action) == 0 if r.name == "block-ips"][0]
    error_message = "block-ips debía ser Block"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.action[0].allow) == 1 && length(r.action[0].block) == 0 if r.name == "allow-v6"][0]
    error_message = "allow-v6 debía ser Allow"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.action[0].count) == 1 && length(r.action[0].block) == 0 if r.name == "rate-one-prefix"][0]
    error_message = "rate-one-prefix debía ser Count"
  }
  # Grupo administrado: override_action none (no allow/count) y sin action.
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.action) == 0 && length(r.override_action[0].none) == 1 && length(r.override_action[0].count) == 0 if r.name == "managed-common"][0]
    error_message = "managed-common debía tener override_action none"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.action) == 0 && length(r.override_action[0].count) == 1 && length(r.override_action[0].none) == 0 if r.name == "managed-count"][0]
    error_message = "managed-count debía tener override_action count"
  }
}

run "statements_existentes" {
  command = apply

  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : r.statement[0].ip_set_reference_statement[0].arn == aws_wafv2_ip_set.ip_set["api-block-ips"].arn && length(r.statement[0].ip_set_reference_statement[0].ip_set_forwarded_ip_config) == 0 if r.name == "block-ips"][0]
    error_message = "block-ips debía referenciar su IP set"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : sort(r.statement[0].geo_match_statement[0].country_codes) == tolist(["CN", "RU"]) if r.name == "geo"][0]
    error_message = "Cambió el geo match"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].managed_rule_group_statement[0].name == "AWSManagedRulesCommonRuleSet" &&
      r.statement[0].managed_rule_group_statement[0].vendor_name == "AWS" &&
      r.statement[0].managed_rule_group_statement[0].rule_action_override[0].name == "SizeRestrictions_BODY" &&
      length(r.statement[0].managed_rule_group_statement[0].rule_action_override[0].action_to_use[0].count) == 1
    ) if r.name == "managed-common"][0]
    error_message = "Cambió el managed rule group"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      length(r.statement[0].sqli_match_statement[0].field_to_match[0].all_query_arguments) == 1 &&
      toset([for t in r.statement[0].sqli_match_statement[0].text_transformation : "${t.priority}:${t.type}"]) == toset(["1:URL_DECODE", "2:HTML_ENTITY_DECODE"])
    ) if r.name == "sqli"][0]
    error_message = "Cambió el sqli_match_statement (prioridades index+1)"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].byte_match_statement[0].positional_constraint == "CONTAINS" &&
      r.statement[0].byte_match_statement[0].search_string == "BadBot" &&
      r.statement[0].byte_match_statement[0].field_to_match[0].single_header[0].name == "user-agent" &&
      sort([for t in r.statement[0].byte_match_statement[0].text_transformation : "${t.priority}:${t.type}"]) == tolist(["1:LOWERCASE", "2:NONE"])
    ) if r.name == "bad-bot"][0]
    error_message = "Cambió el byte_match_statement de encabezado"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].regex_pattern_set_reference_statement[0].arn == aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"].arn &&
      length(r.statement[0].regex_pattern_set_reference_statement[0].field_to_match[0].uri_path) == 1 &&
      toset([for t in r.statement[0].regex_pattern_set_reference_statement[0].text_transformation : "${t.priority}:${t.type}"]) == toset(["1:NONE"])
    ) if r.name == "regex-admin"][0]
    error_message = "Cambió el regex_pattern_set_reference_statement"
  }
}

run "rate_based" {
  command = apply

  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].rate_based_statement[0].limit == 100 &&
      r.statement[0].rate_based_statement[0].evaluation_window_sec == 60 &&
      r.statement[0].rate_based_statement[0].aggregate_key_type == "FORWARDED_IP" &&
      r.statement[0].rate_based_statement[0].forwarded_ip_config[0].header_name == "X-Forwarded-For" &&
      r.statement[0].rate_based_statement[0].forwarded_ip_config[0].fallback_behavior == "MATCH" &&
      length(r.statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement) == 2 &&
      sort([for s in r.statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement : s.byte_match_statement[0].search_string]) == tolist(["/auth/", "/token"]) &&
      alltrue([for s in r.statement[0].rate_based_statement[0].scope_down_statement[0].or_statement[0].statement : s.byte_match_statement[0].positional_constraint == "STARTS_WITH" && length(s.byte_match_statement[0].field_to_match[0].uri_path) == 1])
    ) if r.name == "rate-prefixes"][0]
    error_message = "Cambió el rate based con forwarded IP y varios prefijos (OR)"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].rate_based_statement[0].limit == 50 &&
      r.statement[0].rate_based_statement[0].evaluation_window_sec == 300 &&
      r.statement[0].rate_based_statement[0].aggregate_key_type == "IP" &&
      length(r.statement[0].rate_based_statement[0].forwarded_ip_config) == 0 &&
      length(r.statement[0].rate_based_statement[0].scope_down_statement[0].or_statement) == 0 &&
      r.statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement[0].search_string == "/login" &&
      r.statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement[0].positional_constraint == "STARTS_WITH" &&
      toset([for t in r.statement[0].rate_based_statement[0].scope_down_statement[0].byte_match_statement[0].text_transformation : "${t.priority}:${t.type}"]) == toset(["0:NONE"])
    ) if r.name == "rate-one-prefix"][0]
    error_message = "Cambió el rate based con un solo prefijo"
  }
  assert {
    condition = [for r in aws_wafv2_web_acl.waf["api"].rule : (
      r.statement[0].rate_based_statement[0].limit == 2000 &&
      r.statement[0].rate_based_statement[0].evaluation_window_sec == 300 &&
      r.statement[0].rate_based_statement[0].aggregate_key_type == "IP" &&
      length(r.statement[0].rate_based_statement[0].scope_down_statement) == 0
    ) if r.name == "rate-plain"][0]
    error_message = "Cambió el rate based simple (no debe tener scope_down)"
  }
}

run "ip_sets_y_regex_sets" {
  command = apply

  assert {
    condition     = sort(keys(aws_wafv2_ip_set.ip_set)) == tolist(["api-allow-v6", "api-block-ips", "api-disabled-ips"])
    error_message = "Cambiaron las claves for_each de los IP sets"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-block-ips"].name == "acme-demo-dev-ip-set-block-ips" && aws_wafv2_ip_set.ip_set["api-disabled-ips"].name == "acme-demo-dev-ip-set-disabled-ips"
    error_message = "Cambió el nombre físico del IP set"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-block-ips"].scope == "REGIONAL" && aws_wafv2_ip_set.ip_set["api-block-ips"].ip_address_version == "IPV4" && aws_wafv2_ip_set.ip_set["api-block-ips"].description == "bloqueadas" && sort(tolist(aws_wafv2_ip_set.ip_set["api-block-ips"].addresses)) == tolist(["198.51.100.10/32", "203.0.113.0/24"])
    error_message = "Cambiaron atributos del IP set"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-allow-v6"].ip_address_version == "IPV6" && aws_wafv2_ip_set.ip_set["api-allow-v6"].description == "v6 permitidas"
    error_message = "Cambió el IP set IPv6"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-block-ips"].tags == tomap({ name = "acme-demo-dev-ip-set-block-ips", application = "api" })
    error_message = "Cambiaron los tags del IP set"
  }
  assert {
    condition     = sort(keys(aws_wafv2_regex_pattern_set.regex_pattern)) == tolist(["api-regex-admin"])
    error_message = "Cambiaron las claves for_each de los regex pattern sets"
  }
  assert {
    condition     = aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"].name == "acme-demo-dev-pattern-regex-admin" && aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"].scope == "REGIONAL"
    error_message = "Cambió el nombre físico/scope del regex pattern set"
  }
  assert {
    condition     = sort([for x in aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"].regular_expression : x.regex_string]) == tolist(["^/admin.*", "^/debug.*"])
    error_message = "Cambiaron las expresiones del regex pattern set"
  }
  assert {
    condition     = aws_wafv2_regex_pattern_set.regex_pattern["api-regex-admin"].tags == tomap({ name = "acme-demo-dev-pattern-regex-admin", application = "api" })
    error_message = "Cambiaron los tags del regex pattern set"
  }
}

run "logging_y_asociacion" {
  command = apply

  assert {
    condition     = sort(keys(aws_wafv2_web_acl_logging_configuration.logging)) == tolist(["api"])
    error_message = "Cambiaron las claves for_each de logging"
  }
  assert {
    condition     = aws_wafv2_web_acl_logging_configuration.logging["api"].log_destination_configs == toset(["arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-demo"])
    error_message = "Cambió el destino de logging"
  }
  assert {
    condition     = tolist([for f in aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields : f.single_header[0].name if length(f.single_header) == 1]) == tolist(["authorization", "cookie"]) && length(aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields) == 2
    error_message = "Cambiaron los campos redactados por defecto (solo authorization y cookie, en ese orden)"
  }
  assert {
    condition     = sort(keys(aws_wafv2_web_acl_association.association)) == tolist(["api/stage"])
    error_message = "Cambiaron las claves for_each de asociaciones"
  }
  assert {
    condition     = aws_wafv2_web_acl_association.association["api/stage"].resource_arn == "arn:aws:apigateway:us-east-1::/restapis/abc123/stages/v1" && aws_wafv2_web_acl_association.association["api/stage"].web_acl_arn == aws_wafv2_web_acl.waf["api"].arn
    error_message = "Cambió la asociación"
  }
  assert {
    condition     = length(aws_wafv2_web_acl_logging_configuration.logging) == 1 && length(aws_wafv2_web_acl_association.association) == 1
    error_message = "No debe haber logging ni asociaciones para el ACL edge"
  }
}
