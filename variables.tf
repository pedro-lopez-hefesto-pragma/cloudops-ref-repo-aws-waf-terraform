variable "waf_config" {
  type = map(object({
    scope         = string
    description   = string
    default_allow = bool
    rules = list(object({
      enabled  = optional(bool, false) # DEFAULT: false
      name     = string
      priority = number
      allow    = optional(bool, false)
      # count = true => la regla solo registra (no bloquea ni permite). Útil para calibrar antes de bloquear.
      # En grupos administrados, 'allow = true' (histórico) o 'count = true' dejan el grupo en Count.
      # ATENCIÓN: en reglas propias (ip_set, rate, byte match...) 'allow = true' es ALLOW y salta el resto de reglas.
      count = optional(bool, false)
      statement = object({
        # IP Set - Se crea solo si 'addresses' tiene elementos.
        # El scope se hereda del Web ACL (waf.scope), no se define aquí.
        ip_set = optional(object({
          description        = optional(string, "")
          ip_address_version = optional(string, "IPV4")
          addresses          = optional(list(string), []) # CIDRs; lista vacía = no crear (salvo allow_empty = true)
          # OPCIONAL: crear y referenciar el IP set aunque 'addresses' esté vacío (se llenará después, p. ej. una lista
          # de bloqueo que hoy no tiene entradas). Sin esto, una lista vacía no crea el IP set ni el statement.
          allow_empty = optional(bool, false)
          # OPCIONAL: usar la IP de un encabezado (ej. X-Forwarded-For) cuando hay un proxy delante.
          forwarded_ip_config = optional(object({
            header_name       = optional(string, "X-Forwarded-For")
            fallback_behavior = optional(string, "MATCH") # MATCH | NO_MATCH
            position          = optional(string, "ANY")   # FIRST | LAST | ANY
          }), null)
          }), {
          description         = ""
          ip_address_version  = "IPV4"
          addresses           = [] # LISTA VACÍA = no crear
          allow_empty         = false
          forwarded_ip_config = null
        })

        # Managed Rule Group - DEFAULT: null = no crear
        managed_rule_group_statement = optional(object({
          rule_name   = string
          vendor_name = string
          rule_action_override = optional(list(object({
            name = string
            action_to_use = object({
              allow = optional(bool, false)
              block = optional(bool, false)
              count = optional(bool, false)
            })
          })), [])
          }), {
          rule_name            = "" # VACÍO = no crear
          vendor_name          = "" # VACÍO = no crear
          rule_action_override = []
        })

        # SQL Injection - DEFAULT: null = no crear
        sqli_match_statement = optional(object({
          all_query_match      = bool
          text_transformations = list(string)
          }), {
          all_query_match      = false
          text_transformations = [] # LISTA VACÍA = no crear
        })

        # Geo Match - DEFAULT: null = no crear
        geo_match_statement = optional(object({
          country_codes = list(string)
          }), {
          country_codes = [] # LISTA VACÍA = no crear
        })

        # Rate Based - DEFAULT: -1 = no crear
        rate_based_statement = optional(object({
          limit                 = number
          evaluation_window_sec = optional(number, 300)
          aggregate_key_type    = optional(string, "IP")
          # OPCIONAL: contar por la IP de un encabezado (proxy delante). Fuerza aggregate_key_type = FORWARDED_IP.
          forwarded_ip_config = optional(object({
            header_name       = optional(string, "X-Forwarded-For")
            fallback_behavior = optional(string, "MATCH") # MATCH | NO_MATCH
          }), null)
          # OPCIONAL: limitar solo las rutas que empiezan con alguno de estos prefijos (ej. ["/auth/"]).
          scope_down_uri_starts_with = optional(list(string), [])
          }), {
          limit                      = -1 # NEGATIVO = no crear
          evaluation_window_sec      = 300
          aggregate_key_type         = "IP"
          forwarded_ip_config        = null
          scope_down_uri_starts_with = []
        })

        # Byte Match - DEFAULT: null = no crear
        byte_match_statement = optional(object({
          positional_constraint = string
          field_to_match = object({
            single_header = string
          })
          search_string        = string
          text_transformations = list(string)
        })) # NULL completo = no crear

        # Regex Pattern - DEFAULT: null = no crear
        regex_pattern = optional(object({
          regex_strings        = list(string)
          text_transformations = list(string)
          field_to_match = optional(object({
            uri_path = bool
            }), {
            uri_path = true
          })
        })) # NULL completo = no crear
      })
      cloudwatch_metrics_enabled = optional(bool, true)
      sampled_requests_enabled   = optional(bool, true)
    }))
    cloudwatch_metrics_enabled = optional(bool, true)
    sampled_requests_enabled   = optional(bool, true)

    # OPCIONAL: logging del Web ACL (destino con nombre aws-waf-logs-*).
    logging = optional(object({
      log_destination_arn = string
      redacted_headers    = optional(list(string), ["authorization", "cookie"])
      # OPCIONAL: redactar además partes de la petición (no se loguean). Se agregan después de los encabezados.
      redacted_query_string = optional(bool, false)
      redacted_uri_path     = optional(bool, false)
      redacted_method       = optional(bool, false)
    }), null)

    # OPCIONAL: asociaciones a recursos REGIONALES. Mapa etiqueta estática => ARN del recurso.
    # (stage de API Gateway REST, ALB, pool de Cognito). No aplica a CLOUDFRONT.
    associations = optional(map(string), {})
  }))

  validation {
    condition = alltrue([
      for k, waf in var.waf_config :
      contains(["CLOUDFRONT", "REGIONAL"], waf.scope)
    ])
    error_message = "Scope debe ser CLOUDFRONT o REGIONAL."
  }

  validation {
    condition = alltrue([
      for k, waf in var.waf_config :
      waf.scope == "REGIONAL" || length(waf.associations) == 0
    ])
    error_message = "'associations' solo aplica a Web ACLs REGIONAL. Para CLOUDFRONT use web_acl_id en la distribución."
  }

  validation {
    condition = alltrue(flatten([
      for k, waf in var.waf_config : [
        for r in waf.rules :
        r.statement.rate_based_statement.limit < 0 || (
          r.statement.rate_based_statement.limit >= 10 &&
          contains([60, 120, 300, 600], r.statement.rate_based_statement.evaluation_window_sec)
        )
      ]
    ]))
    error_message = "Reglas de tasa: limit debe ser >= 10 y evaluation_window_sec uno de 60, 120, 300 o 600."
  }

  # allow_empty crea el statement de IP set: no puede combinarse con otro tipo de statement en la misma regla.
  validation {
    condition = alltrue(flatten([
      for k, waf in var.waf_config : [
        for r in waf.rules :
        !r.statement.ip_set.allow_empty ? true : (
          (r.statement.managed_rule_group_statement.rule_name != "" ? 1 : 0) +
          (length(r.statement.sqli_match_statement.text_transformations) > 0 ? 1 : 0) +
          (length(r.statement.geo_match_statement.country_codes) > 0 ? 1 : 0) +
          (r.statement.rate_based_statement.limit > 0 ? 1 : 0) +
          (r.statement.byte_match_statement != null ? 1 : 0) +
          (r.statement.regex_pattern != null ? 1 : 0)
        ) == 0
      ]
    ]))
    error_message = "ip_set.allow_empty = true no puede combinarse con otro tipo de statement en la misma regla (una regla tiene un solo statement)."
  }

  validation {
    condition = alltrue(flatten([
      for k, waf in var.waf_config : [
        for r in waf.rules :
        r.statement.rate_based_statement.forwarded_ip_config == null ? true : contains(["MATCH", "NO_MATCH"], r.statement.rate_based_statement.forwarded_ip_config.fallback_behavior)
      ]
    ]))
    error_message = "forwarded_ip_config.fallback_behavior debe ser MATCH o NO_MATCH."
  }
}

variable "client" {
  type        = string
  description = "Nombre del cliente"
}

variable "environment" {
  type        = string
  description = "Entorno (dev, qa, pdn, prod)"

  validation {
    condition     = contains(["dev", "qa", "pdn", "prod"], var.environment)
    error_message = "El entorno debe ser uno de: dev, qa, pdn, prod."
  }
}

variable "project" {
  description = "Nombre del proyecto"
  type        = string

  validation {
    condition     = length(var.project) > 2 && length(var.project) <= 15
    error_message = "El nombre del proyecto debe tener entre 3 y 15 caracteres."
  }
}