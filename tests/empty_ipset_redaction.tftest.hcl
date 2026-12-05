# Funcionalidad nueva: ip_set.allow_empty (IP set sin direcciones) y redacción de query_string / uri_path / method en logging.
# Sin estas opciones rige tests/backward_compat.tftest.hcl.

mock_provider "aws" {
  alias = "project"

  mock_resource "aws_wafv2_web_acl" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/demo/11111111-1111-1111-1111-111111111111" }
  }
  mock_resource "aws_wafv2_ip_set" {
    defaults = { arn = "arn:aws:wafv2:us-east-1:123456789012:regional/ipset/demo/22222222-2222-2222-2222-222222222222" }
  }
}

variables {
  client      = "acme"
  project     = "demo"
  environment = "dev"
}

run "ip_set_vacio_con_allow_empty_se_crea_y_se_referencia" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "empty-v4", priority = 0, statement = { ip_set = { description = "bloqueo ipv4", addresses = [], allow_empty = true } } },
          { enabled = true, name = "empty-v6", priority = 1, statement = { ip_set = { description = "bloqueo ipv6", ip_address_version = "IPV6", allow_empty = true } } },
          { enabled = true, name = "filled", priority = 2, statement = { ip_set = { description = "con direcciones", addresses = ["203.0.113.0/24"] } } },
        ]
      }
    }
  }

  assert {
    condition     = toset(keys(aws_wafv2_ip_set.ip_set)) == toset(["api-empty-v4", "api-empty-v6", "api-filled"])
    error_message = "Los IP sets vacíos con allow_empty deben crearse con la misma clave de siempre"
  }
  assert {
    condition     = length(aws_wafv2_ip_set.ip_set["api-empty-v4"].addresses) == 0 && aws_wafv2_ip_set.ip_set["api-empty-v4"].name == "acme-demo-dev-ip-set-empty-v4" && aws_wafv2_ip_set.ip_set["api-empty-v4"].ip_address_version == "IPV4"
    error_message = "IP set vacío con atributos inesperados"
  }
  assert {
    condition     = aws_wafv2_ip_set.ip_set["api-empty-v6"].ip_address_version == "IPV6"
    error_message = "Cambió la versión de IP del IP set vacío"
  }
  assert {
    condition     = toset([for r in aws_wafv2_web_acl.waf["api"].rule : r.name]) == toset(["empty-v4", "empty-v6", "filled"])
    error_message = "Las reglas con IP set vacío deben estar en el ACL"
  }
  assert {
    condition     = [for r in aws_wafv2_web_acl.waf["api"].rule : length(r.statement[0].ip_set_reference_statement) == 1 if r.name == "empty-v4"][0]
    error_message = "La regla con IP set vacío debe tener ip_set_reference_statement"
  }
}

run "sin_allow_empty_la_lista_vacia_sigue_sin_crear_nada" {
  command = apply

  # Comportamiento histórico: addresses = [] => ni IP set ni statement.
  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = true, name = "empty", priority = 0, statement = { ip_set = { description = "vacío", addresses = [] } } },
        ]
      }
    }
  }

  assert {
    condition     = length(aws_wafv2_ip_set.ip_set) == 0
    error_message = "Sin allow_empty no debe crearse un IP set vacío"
  }
  assert {
    condition     = length([for r in aws_wafv2_web_acl.waf["api"].rule : r.name if length(r.statement[0].ip_set_reference_statement) > 0]) == 0
    error_message = "Sin allow_empty no debe haber ip_set_reference_statement"
  }
}

run "allow_empty_en_regla_deshabilitada_crea_el_ip_set_sin_regla" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          { enabled = false, name = "off", priority = 0, statement = { ip_set = { description = "off", allow_empty = true } } },
        ]
      }
    }
  }

  assert {
    condition     = toset(keys(aws_wafv2_ip_set.ip_set)) == toset(["api-off"]) && length(aws_wafv2_web_acl.waf["api"].rule) == 0
    error_message = "El IP set no depende de enabled (igual que con direcciones): se crea, pero la regla no aparece"
  }
}

run "allow_empty_no_se_combina_con_otro_statement" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          {
            enabled  = true
            name     = "mixed"
            priority = 0
            statement = {
              ip_set              = { description = "x", allow_empty = true }
              geo_match_statement = { country_codes = ["RU"] }
            }
          },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "allow_empty_no_se_combina_con_rate_based" {
  command = plan

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules = [
          {
            enabled  = true
            name     = "mixed"
            priority = 0
            statement = {
              ip_set               = { description = "x", allow_empty = true }
              rate_based_statement = { limit = 100 }
            }
          },
        ]
      }
    }
  }

  expect_failures = [var.waf_config]
}

run "redaccion_de_query_string_uri_path_y_method" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules         = []
        logging = {
          log_destination_arn   = "arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-demo"
          redacted_query_string = true
          redacted_uri_path     = true
          redacted_method       = true
        }
      }
    }
  }

  assert {
    condition     = length(aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields) == 5
    error_message = "Debe haber 2 encabezados por defecto + query_string + uri_path + method"
  }
  assert {
    condition     = tolist([for f in aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields : f.single_header[0].name if length(f.single_header) == 1]) == tolist(["authorization", "cookie"])
    error_message = "Los encabezados redactados deben conservar su orden"
  }
  assert {
    condition     = length([for f in aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields : 1 if length(f.query_string) == 1]) == 1
    error_message = "Falta redacted_fields.query_string"
  }
  assert {
    condition     = length([for f in aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields : 1 if length(f.uri_path) == 1]) == 1
    error_message = "Falta redacted_fields.uri_path"
  }
  assert {
    condition     = length([for f in aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields : 1 if length(f.method) == 1]) == 1
    error_message = "Falta redacted_fields.method"
  }
}

run "redaccion_solo_query_string_y_headers_vacios" {
  command = apply

  variables {
    waf_config = {
      "api" = {
        scope         = "REGIONAL"
        description   = "WAF api demo"
        default_allow = true
        rules         = []
        logging = {
          log_destination_arn   = "arn:aws:logs:us-east-1:123456789012:log-group:aws-waf-logs-demo"
          redacted_headers      = []
          redacted_query_string = true
        }
      }
    }
  }

  assert {
    condition     = length(aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields) == 1 && length(aws_wafv2_web_acl_logging_configuration.logging["api"].redacted_fields[0].query_string) == 1
    error_message = "Solo debe redactarse query_string"
  }
}
