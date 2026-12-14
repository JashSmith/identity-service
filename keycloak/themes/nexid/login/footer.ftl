<#--
  Nexid branding of an application's login page. keycloak.v2 calls this macro inside the login card; when the
  application's client has iam.login.mode=branded, it adds the application's logo, title and colour.
  Values are written by the Identity Gateway, which validates them (plain text, https logo, #RRGGBB with enough
  contrast). They are still checked here and HTML-escaped by FreeMarker, so a bad attribute cannot inject markup.
-->
<#macro content>
  <#if client?? && ((client.getAttribute("iam.login.mode"))!"") == "branded">
    <#assign nexidColor = (client.getAttribute("iam.login.primary_color"))!"">
    <#assign nexidLogo = (client.getAttribute("iam.login.logo_url"))!"">
    <#assign nexidTitle = (client.getAttribute("iam.login.title"))!"">
    <#assign nexidSubtitle = (client.getAttribute("iam.login.subtitle"))!"">
    <#assign nexidBackground = (client.getAttribute("iam.login.background"))!"pattern">
    <#if nexidColor?matches("^#[0-9a-fA-F]{6}$")>
      <style>:root { --nexid-brand: ${nexidColor}; }</style>
    </#if>
    <div class="nexid-brand" data-background="${nexidBackground?matches("^(pattern|plain|gradient)$")?then(nexidBackground, "pattern")}">
      <#if nexidLogo?starts_with("https://")>
        <img class="nexid-brand__logo" src="${nexidLogo}" alt="" referrerpolicy="no-referrer">
      </#if>
      <#if nexidTitle?has_content>
        <p class="nexid-brand__title">${nexidTitle}</p>
      </#if>
      <#if nexidSubtitle?has_content>
        <p class="nexid-brand__subtitle">${nexidSubtitle}</p>
      </#if>
    </div>
  </#if>
</#macro>
