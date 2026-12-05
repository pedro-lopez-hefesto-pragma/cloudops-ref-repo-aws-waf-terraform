resource "aws_wafv2_web_acl" "waf" {
  provider    = aws.project
  for_each    = var.waf_config
  name        = join("-", [var.client, var.project, var.environment, "waf", each.key])
  description = each.value.description
  scope       = each.value.scope

  default_action {
    dynamic "allow" {
      for_each = each.value.default_allow ? [1] : []
      content {}
    }
    dynamic "block" {
      for_each = !each.value.default_allow ? [1] : []
      content {}
    }
  }

  dynamic "rule" {
    for_each = [for rule in each.value.rules : rule if rule.enabled == true]
    content {
      name     = rule.value.name
      priority = rule.value.priority

      # LÓGICA: Solo action si NO es managed rule
      dynamic "action" {
        for_each = rule.value.statement.managed_rule_group_statement.rule_name == "" ? [1] : []
        content {
          # count = true tiene prioridad: la regla solo registra, no bloquea ni permite.
          dynamic "allow" {
            for_each = rule.value.allow && !rule.value.count ? [1] : []
            content {}
          }
          dynamic "block" {
            for_each = !rule.value.allow && !rule.value.count ? [1] : []
            content {}
          }
          dynamic "count" {
            for_each = rule.value.count ? [1] : []
            content {}
          }
        }
      }

      # LÓGICA: Solo override_action si ES managed rule
      # En grupos administrados, 'allow = true' (comportamiento histórico) o 'count = true' => Count del grupo.
      dynamic "override_action" {
        for_each = rule.value.statement.managed_rule_group_statement.rule_name != "" ? [1] : []
        content {
          dynamic "count" {
            for_each = rule.value.allow || rule.value.count ? [1] : []
            content {}
          }
          dynamic "none" {
            for_each = !(rule.value.allow || rule.value.count) ? [1] : []
            content {}
          }
        }
      }

      statement {
        # SOLO crear si scope NO está vacío
        dynamic "ip_set_reference_statement" {
          for_each = (length(rule.value.statement.ip_set.addresses) > 0 || rule.value.statement.ip_set.arn != null) ? [rule.value.statement.ip_set] : []
          content {
            # Si 'arn' viene informado se referencia un IP set externo (no se crea ninguno).
            arn = ip_set_reference_statement.value.arn != null ? ip_set_reference_statement.value.arn : aws_wafv2_ip_set.ip_set["${each.key}-${rule.value.name}"].arn

            # OPCIONAL: evaluar la IP del encabezado (ej. X-Forwarded-For) cuando hay un proxy delante.
            dynamic "ip_set_forwarded_ip_config" {
              for_each = ip_set_reference_statement.value.forwarded_ip_config != null ? [ip_set_reference_statement.value.forwarded_ip_config] : []
              content {
                header_name       = ip_set_forwarded_ip_config.value.header_name
                fallback_behavior = ip_set_forwarded_ip_config.value.fallback_behavior
                position          = ip_set_forwarded_ip_config.value.position
              }
            }
          }
        }

        # SOLO crear si rule_name NO está vacío
        dynamic "managed_rule_group_statement" {
          for_each = rule.value.statement.managed_rule_group_statement.rule_name != "" ? [rule.value.statement.managed_rule_group_statement] : []
          content {
            name        = managed_rule_group_statement.value.rule_name
            vendor_name = managed_rule_group_statement.value.vendor_name

            dynamic "rule_action_override" {
              for_each = managed_rule_group_statement.value.rule_action_override
              content {
                name = rule_action_override.value.name
                action_to_use {
                  dynamic "allow" {
                    for_each = rule_action_override.value.action_to_use.allow ? [1] : []
                    content {}
                  }
                  dynamic "block" {
                    for_each = rule_action_override.value.action_to_use.block ? [1] : []
                    content {}
                  }
                  dynamic "count" {
                    for_each = rule_action_override.value.action_to_use.count ? [1] : []
                    content {}
                  }
                }
              }
            }
          }
        }

        # SOLO crear si transformations NO está vacía
        dynamic "sqli_match_statement" {
          for_each = length(rule.value.statement.sqli_match_statement.text_transformations) > 0 ? [rule.value.statement.sqli_match_statement] : []
          content {
            dynamic "field_to_match" {
              for_each = sqli_match_statement.value.all_query_match ? [1] : []
              content {
                all_query_arguments {}
              }
            }
            dynamic "text_transformation" {
              for_each = sqli_match_statement.value.text_transformations
              content {
                priority = index(sqli_match_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }

        # SOLO crear si country_codes NO está vacía
        dynamic "geo_match_statement" {
          for_each = length(rule.value.statement.geo_match_statement.country_codes) > 0 ? [rule.value.statement.geo_match_statement] : []
          content {
            country_codes = geo_match_statement.value.country_codes
          }
        }

        # SOLO crear si limit es positivo
        dynamic "rate_based_statement" {
          for_each = rule.value.statement.rate_based_statement.limit > 0 ? [rule.value.statement.rate_based_statement] : []
          content {
            limit                 = rate_based_statement.value.limit
            evaluation_window_sec = rate_based_statement.value.evaluation_window_sec
            # Con forwarded_ip_config la clave de agregación debe ser FORWARDED_IP.
            aggregate_key_type = rate_based_statement.value.forwarded_ip_config != null ? "FORWARDED_IP" : rate_based_statement.value.aggregate_key_type

            dynamic "forwarded_ip_config" {
              for_each = rate_based_statement.value.forwarded_ip_config != null ? [rate_based_statement.value.forwarded_ip_config] : []
              content {
                header_name       = forwarded_ip_config.value.header_name
                fallback_behavior = forwarded_ip_config.value.fallback_behavior
              }
            }

            # OPCIONAL: limitar solo las peticiones cuya ruta empieza con alguno de los prefijos.
            dynamic "scope_down_statement" {
              for_each = length(rate_based_statement.value.scope_down_uri_starts_with) > 0 ? [rate_based_statement.value.scope_down_uri_starts_with] : []
              content {
                # Un solo prefijo: byte_match directo.
                dynamic "byte_match_statement" {
                  for_each = length(scope_down_statement.value) == 1 ? [scope_down_statement.value[0]] : []
                  content {
                    positional_constraint = rate_based_statement.value.scope_down_positional_constraint
                    search_string         = byte_match_statement.value
                    field_to_match {
                      uri_path {}
                    }
                    text_transformation {
                      priority = 0
                      type     = "NONE"
                    }
                  }
                }
                # Varios prefijos: OR (WAF exige al menos 2 sentencias).
                dynamic "or_statement" {
                  for_each = length(scope_down_statement.value) > 1 ? [1] : []
                  content {
                    dynamic "statement" {
                      for_each = scope_down_statement.value
                      content {
                        byte_match_statement {
                          positional_constraint = rate_based_statement.value.scope_down_positional_constraint
                          search_string         = statement.value
                          field_to_match {
                            uri_path {}
                          }
                          text_transformation {
                            priority = 0
                            type     = "NONE"
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }

        # SOLO crear si NO es null
        dynamic "byte_match_statement" {
          for_each = rule.value.statement.byte_match_statement != null ? [rule.value.statement.byte_match_statement] : []
          content {
            positional_constraint = byte_match_statement.value.positional_constraint
            field_to_match {
              single_header {
                name = byte_match_statement.value.field_to_match.single_header
              }
            }
            search_string = byte_match_statement.value.search_string
            dynamic "text_transformation" {
              for_each = byte_match_statement.value.text_transformations
              content {
                priority = index(byte_match_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }

        # SOLO crear si NO es null
        dynamic "regex_pattern_set_reference_statement" {
          for_each = rule.value.statement.regex_pattern != null ? [rule.value.statement.regex_pattern] : []
          content {
            arn = aws_wafv2_regex_pattern_set.regex_pattern["${each.key}-${rule.value.name}"].arn
            field_to_match {
              uri_path {}
            }
            dynamic "text_transformation" {
              for_each = regex_pattern_set_reference_statement.value.text_transformations
              content {
                priority = index(regex_pattern_set_reference_statement.value.text_transformations, text_transformation.value) + 1
                type     = text_transformation.value
              }
            }
          }
        }
      }

      visibility_config {
        cloudwatch_metrics_enabled = rule.value.cloudwatch_metrics_enabled
        metric_name                = join("-", [var.client, var.project, var.environment, "rule", "log", rule.value.name])
        sampled_requests_enabled   = rule.value.sampled_requests_enabled
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = each.value.cloudwatch_metrics_enabled
    metric_name                = join("-", [var.client, var.project, var.environment, "waf", "log", each.key])
    sampled_requests_enabled   = each.value.sampled_requests_enabled
  }

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "waf", each.key]) },
    { application = each.key },
    each.value.additional_tags
  )
}

# SOLO crear IP Sets si scope NO está vacío Y regla está habilitada
resource "aws_wafv2_ip_set" "ip_set" {
  provider = aws.project
  # El ciclo de vida del IP set NO depende de rule.enabled: se crea mientras
  # tenga direcciones. Así, deshabilitar la regla solo quita la referencia del
  # Web ACL sin destruir el IP set, evitando el WAFAssociatedItemException que
  # se produce por la carrera entre UpdateWebACL y DeleteIPSet.
  for_each = { for item in flatten([
    for waf_key, waf in var.waf_config : [
      for rule in waf.rules : {
        "application" : waf_key
        "scope" : waf.scope
        "rule_name" : rule.name
        "ip_set" : rule.statement.ip_set
      } if length(rule.statement.ip_set.addresses) > 0 && rule.statement.ip_set.arn == null
    ]
  ]) : "${item.application}-${item.rule_name}" => item }

  name               = join("-", [var.client, var.project, var.environment, "ip", "set", each.value.rule_name])
  description        = each.value.ip_set.description
  scope              = each.value.scope
  ip_address_version = each.value.ip_set.ip_address_version
  addresses          = each.value.ip_set.addresses

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "ip", "set", each.value.rule_name]) },
    { application = each.value.application }
  )

  # Si en algún cambio futuro el IP set sí debe reemplazarse, crear el nuevo
  # antes de destruir el viejo reduce la ventana de asociación con el Web ACL.
  lifecycle {
    create_before_destroy = true
  }
}

# SOLO crear Regex Patterns si NO es null Y regla está habilitada
resource "aws_wafv2_regex_pattern_set" "regex_pattern" {
  provider = aws.project
  for_each = { for item in flatten([
    for waf_key, waf in var.waf_config : [
      for rule in waf.rules : {
        "application" : waf_key
        "scope" : waf.scope
        "rule_name" : rule.name
        "regex_strings" : rule.statement.regex_pattern.regex_strings
      } if rule.statement.regex_pattern != null &&
      rule.enabled == true
    ]
  ]) : "${item.application}-${item.rule_name}" => item }

  name  = join("-", [var.client, var.project, var.environment, "pattern", each.value.rule_name])
  scope = each.value.scope

  dynamic "regular_expression" {
    for_each = each.value.regex_strings
    content {
      regex_string = regular_expression.value
    }
  }

  tags = merge(
    { name = join("-", [var.client, var.project, var.environment, "pattern", each.value.rule_name]) },
    { application = each.value.application }
  )
}

# OPCIONAL: logging del Web ACL. Solo se crea si 'logging' está definido en waf_config.
# El destino (CloudWatch Logs, S3 o Firehose) debe existir y su nombre debe empezar por "aws-waf-logs-".
# Para CloudWatch Logs el ARN NO debe terminar en ":*". Si el scope es CLOUDFRONT, el destino debe estar en us-east-1.
resource "aws_wafv2_web_acl_logging_configuration" "logging" {
  provider = aws.project
  for_each = { for k, waf in var.waf_config : k => waf.logging if waf.logging != null }

  resource_arn            = aws_wafv2_web_acl.waf[each.key].arn
  log_destination_configs = [each.value.log_destination_arn]

  # Campos sensibles que no deben quedar en los logs.
  dynamic "redacted_fields" {
    for_each = each.value.redacted_headers
    content {
      single_header {
        name = lower(redacted_fields.value)
      }
    }
  }

  dynamic "redacted_fields" {
    for_each = each.value.redact_query_string ? [1] : []
    content {
      query_string {}
    }
  }

  dynamic "redacted_fields" {
    for_each = each.value.redact_uri_path ? [1] : []
    content {
      uri_path {}
    }
  }
}

# OPCIONAL: asociación del Web ACL a recursos REGIONALES (stage de API Gateway REST, ALB, pool de Cognito, etc.).
# Para CloudFront NO se usa este recurso: el Web ACL se asigna con 'web_acl_id' en la distribución.
# La clave del mapa es una etiqueta estática (conocida en el plan); el valor es el ARN del recurso.
# Un recurso solo puede tener un Web ACL: no lo asocien también desde otro módulo.
resource "aws_wafv2_web_acl_association" "association" {
  provider = aws.project
  for_each = merge([
    for waf_key, waf in var.waf_config : {
      for label, arn in waf.associations : "${waf_key}/${label}" => {
        waf_key      = waf_key
        resource_arn = arn
      }
    }
  ]...)

  web_acl_arn  = aws_wafv2_web_acl.waf[each.value.waf_key].arn
  resource_arn = each.value.resource_arn
}
