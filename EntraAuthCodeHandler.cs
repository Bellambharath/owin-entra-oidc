using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Notifications;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using System;
using System.Collections.Generic;
using System.Configuration;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Claims;
using System.Threading.Tasks;

namespace SsoDemo
{
    public class EntraAuthCodeHandler
    {
        public static async Task<AuthorizationCodeReceivedNotification> GenerateAuthenticationTicket(
            AuthorizationCodeReceivedNotification n,
            string authenticationType,
            string nameType,
            string roleType)
        {
            try
            {
                var identity = (n.AuthenticationTicket != null && n.AuthenticationTicket.Identity != null)
                    ? n.AuthenticationTicket.Identity
                    : new ClaimsIdentity(authenticationType, nameType, roleType);

                if (!string.IsNullOrEmpty(n.ProtocolMessage.IdToken))
                {
                    identity.AddClaim(new Claim("id_token", n.ProtocolMessage.IdToken));
                }

                var authority = ConfigurationManager.AppSettings["EntraAuthority"];
                var tokenEndpoint = authority;
                if (string.IsNullOrWhiteSpace(tokenEndpoint))
                {
                    tokenEndpoint = "https://login.microsoftonline.com/common/oauth2/v2.0/token";
                }
                else if (tokenEndpoint.EndsWith("/v2.0", StringComparison.OrdinalIgnoreCase))
                {
                    tokenEndpoint = tokenEndpoint.Substring(0, tokenEndpoint.Length - "/v2.0".Length) + "/oauth2/v2.0/token";
                }
                else if (!tokenEndpoint.EndsWith("/oauth2/v2.0/token", StringComparison.OrdinalIgnoreCase))
                {
                    tokenEndpoint = tokenEndpoint.TrimEnd('/') + "/oauth2/v2.0/token";
                }

                var pm = (n != null) ? n.ProtocolMessage : null;
                var protocolRedirect = (pm != null) ? pm.RedirectUri : null;
                var protocolClientId = (pm != null) ? pm.ClientId : null;
                var codeLen = (n != null && n.Code != null) ? n.Code.Length : 0;

                Trace.TraceInformation(string.Format(
                    "Entra token request config: endpoint={0}; authority={1}; client_id={2}; redirect_uri={3}; protocol_redirect={4}; protocol_client_id={5}; code_len={6}",
                    tokenEndpoint,
                    authority,
                    ConfigurationManager.AppSettings["EntraClientId"],
                    ConfigurationManager.AppSettings["EntraRedirectUri"],
                    protocolRedirect,
                    protocolClientId,
                    codeLen));

                var values = new List<KeyValuePair<string, string>>
                {
                    new KeyValuePair<string, string>("grant_type", "authorization_code"),
                    new KeyValuePair<string, string>("client_id", ConfigurationManager.AppSettings["EntraClientId"]),
                    new KeyValuePair<string, string>("client_secret", ConfigurationManager.AppSettings["EntraClientSecret"]),
                    new KeyValuePair<string, string>("code", n.Code),
                    new KeyValuePair<string, string>("redirect_uri", ConfigurationManager.AppSettings["EntraRedirectUri"]),
                };

                using (var client = new HttpClient())
                {
                    var response = await client.PostAsync(tokenEndpoint, new FormUrlEncodedContent(values));
                    var responseString = await response.Content.ReadAsStringAsync();

                    if (!response.IsSuccessStatusCode)
                    {
                        Trace.TraceError("Unable to get Request Authorization Code: " + response.StatusCode + " " + responseString);
                        return n;
                    }

                    var tokenResponse = JObject.Parse(responseString);

                    var accessToken = tokenResponse.Value<string>("access_token");
                    var refreshToken = tokenResponse.Value<string>("refresh_token");
                    var idToken = tokenResponse.Value<string>("id_token");

                    if (!string.IsNullOrEmpty(accessToken))
                        identity.AddClaim(new Claim("access_token", accessToken));
                    if (!string.IsNullOrEmpty(refreshToken))
                        identity.AddClaim(new Claim("refresh_token", refreshToken));
                    if (!string.IsNullOrEmpty(idToken))
                        identity.AddClaim(new Claim("id_token", idToken));

                    var idpClaim = identity.Claims.FirstOrDefault(c => c.Type == "idp_source");
                    var idpValue = (idpClaim != null) ? idpClaim.Value : null;

                    if (!string.IsNullOrWhiteSpace(idpValue))
                    {
                        identity.AddClaim(new Claim("idp", idpValue));
                    }
                    else
                    {
                        Trace.TraceWarning("Missing claim idp_source; continuing without idp claim.");
                    }

                    string userName = string.Empty;

                    try
                    {
                        var oidClaimGraph = identity.FindFirst("oid");
                        var userId = (oidClaimGraph != null) ? oidClaimGraph.Value : null;
                        if (!string.IsNullOrWhiteSpace(userId))
                        {
                            var endPoint = new Uri(string.Format("https://graph.microsoft.com/v1.0/users/{0}?$select=customSecurityAttributes", userId));
                            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue(
                                "Bearer",
                                EntraAuthCodeHandler.GetAccessTokenAsync().GetAwaiter().GetResult());
                            response = client.GetAsync(endPoint).ConfigureAwait(false).GetAwaiter().GetResult();

                            var json = response.Content.ReadAsStringAsync().ConfigureAwait(false).GetAwaiter().GetResult();
                            var obj = JObject.Parse(json);
                            List<string> commcellIds = new List<string>();

                            if (response.StatusCode == System.Net.HttpStatusCode.OK)
                            {
                                var ccIdToken = obj.SelectToken("customSecurityAttributes.CommcellID.CcId");
                                Trace.TraceInformation("ccIdToken :" + ccIdToken);

                                if (ccIdToken != null && ccIdToken.Type != JTokenType.Null)
                                {
                                    commcellIds = ccIdToken.ToObject<List<string>>() ?? new List<string>();

                                    if (commcellIds.Count == 1)
                                    {
                                        userName = commcellIds[0];
                                    }
                                    else if (commcellIds.Count > 1)
                                    {
                                        var commcellIdsJson = JsonConvert.SerializeObject(commcellIds);
                                        identity.AddClaim(new Claim("associatedCommCells", commcellIdsJson));
                                        identity.AddClaim(new Claim("needs_commcell_selection", "true"));
                                    }
                                    else
                                    {
                                        var emailClaimGraph = identity.FindFirst("email");
                                        userName = (emailClaimGraph != null) ? emailClaimGraph.Value : null;
                                    }
                                }
                                else
                                {
                                    var emailClaimGraph = identity.FindFirst("email");
                                    userName = (emailClaimGraph != null) ? emailClaimGraph.Value : null;
                                }
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        Trace.TraceError("Graph lookup failed: " + ex);
                    }

                    if (string.IsNullOrWhiteSpace(userName))
                    {
                        var emailClaimFallback = identity.FindFirst("email");
                        userName = (emailClaimFallback != null) ? emailClaimFallback.Value : null;
                    }

                    var preferredClaim = identity.FindFirst("preferred_username");
                    var emailClaim = identity.FindFirst("email");
                    var subClaim = identity.FindFirst("sub");
                    var oidClaim = identity.FindFirst("oid");

                    var preferredValue = (preferredClaim != null) ? preferredClaim.Value : null;
                    if (string.IsNullOrWhiteSpace(preferredValue) && emailClaim != null)
                        preferredValue = emailClaim.Value;
                    if (string.IsNullOrWhiteSpace(preferredValue) && subClaim != null)
                        preferredValue = subClaim.Value;

                    if (preferredClaim == null && !string.IsNullOrWhiteSpace(preferredValue))
                        identity.AddClaim(new Claim("preferred_username", preferredValue));

                    var nameIdClaim = identity.FindFirst(ClaimTypes.NameIdentifier);
                    if (nameIdClaim == null)
                    {
                        var nameIdValue = (subClaim != null && !string.IsNullOrEmpty(subClaim.Value))
                            ? subClaim.Value
                            : (oidClaim != null ? oidClaim.Value : preferredValue);
                        if (!string.IsNullOrWhiteSpace(nameIdValue))
                            identity.AddClaim(new Claim(ClaimTypes.NameIdentifier, nameIdValue));
                    }

                    if (!string.IsNullOrEmpty(userName))
                    {
                        var valueType = (subClaim != null) ? subClaim.ValueType : ClaimValueTypes.String;
                        var issuer = (subClaim != null) ? subClaim.Issuer : ClaimsIdentity.DefaultIssuer;
                        var originalIssuer = (subClaim != null) ? subClaim.OriginalIssuer : ClaimsIdentity.DefaultIssuer;

                        identity.AddClaim(new Claim("Subject", userName, valueType, issuer, originalIssuer));
                    }

                    var props = (n.AuthenticationTicket != null) ? n.AuthenticationTicket.Properties : null;
                    if (props == null)
                        props = new AuthenticationProperties();

                    n.AuthenticationTicket = new AuthenticationTicket(
                        new ClaimsIdentity(identity.Claims, authenticationType, nameType, roleType),
                        props
                    );
                }

                return n;
            }
            catch (Exception ex)
            {
                Trace.TraceError("Unable to generate authentication ticket: " + ex);
                throw;
            }
        }

        static readonly HttpClient _http = new HttpClient();

        public static async Task<string> GetAccessTokenAsync()
        {
            var tenant = ConfigurationManager.AppSettings["EntratenantId"];
            var clientId = ConfigurationManager.AppSettings["BearerClientId"];
            var clientSecret = ConfigurationManager.AppSettings["BearerSecret"];
            var scope = "https://graph.microsoft.com/.default";

            var tokenEndpoint = string.Format("https://login.microsoftonline.com/{0}/oauth2/v2.0/token", tenant);

            var form = new Dictionary<string, string>
            {
                { "client_id", clientId },
                { "scope", scope },
                { "client_secret", clientSecret },
                { "grant_type", "client_credentials" }
            };

            using (var content = new FormUrlEncodedContent(form))
            using (var resp = await _http.PostAsync(tokenEndpoint, content).ConfigureAwait(false))
            {
                var body = await resp.Content.ReadAsStringAsync().ConfigureAwait(false);

                if (!resp.IsSuccessStatusCode)
                    throw new Exception(string.Format("Token request failed ({0}): {1}", (int)resp.StatusCode, body));

                var obj = JObject.Parse(body);
                var tokenObj = obj["access_token"];
                var token = (tokenObj != null) ? tokenObj.ToString() : null;
                if (string.IsNullOrEmpty(token))
                    throw new Exception("access_token not found in token response.");

                return token;
            }
        }
    }
}
