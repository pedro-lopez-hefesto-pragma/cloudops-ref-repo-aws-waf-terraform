output "waf_info" {
  description = "Información de las Web ACLs creadas"
  value = {
    for waf_key, waf in aws_wafv2_web_acl.waf : waf_key => {
      "waf_arn" = waf.arn
      "waf_id"  = waf.id
      "scope"   = waf.scope
    }
  }
}

output "ip_sets_info" {
  description = "Información de los IP Sets creados"
  value = {
    for ip_set_key, ip_set in aws_wafv2_ip_set.ip_set : ip_set_key => {
      "arn"   = ip_set.arn
      "id"    = ip_set.id
      "scope" = ip_set.scope
    }
  }
}

output "regex_patterns_info" {
  description = "Información de los Regex Pattern Sets creados"
  value = {
    for regex_key, regex in aws_wafv2_regex_pattern_set.regex_pattern : regex_key => {
      "arn"   = regex.arn
      "id"    = regex.id
      "scope" = regex.scope
    }
  }
}

output "associations_info" {
  description = "Asociaciones del Web ACL con recursos regionales (clave: <waf>/<etiqueta>)"
  value = {
    for key, assoc in aws_wafv2_web_acl_association.association : key => {
      "web_acl_arn"  = assoc.web_acl_arn
      "resource_arn" = assoc.resource_arn
    }
  }
}

output "logging_info" {
  description = "Configuración de logging de los Web ACLs que la tienen habilitada"
  value = {
    for key, log in aws_wafv2_web_acl_logging_configuration.logging : key => {
      "log_destination" = log.log_destination_configs
    }
  }
}
