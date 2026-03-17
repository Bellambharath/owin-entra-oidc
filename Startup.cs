using System;
using System.Collections.Generic;
using System.Configuration;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Threading.Tasks;

using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using Microsoft.Owin;
using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;
using Microsoft.Owin.Security.Notifications;
using Microsoft.Owin.Security.OpenIdConnect;

using Owin;

[assembly: OwinStartup(typeof(SsoDemo.Startup))]

namespace SsoDemo
{
    public class Startup
    {
        public void Configuration(IAppBuilder app)
        {
            var cookieSchema = ConfigurationManager.AppSettings["CookieSchema"];
            if (string.IsNullOrWhiteSpace(cookieSchema))
                cookieSchema = CookieAuthenticationDefaults.AuthenticationType;

            
            app.SetDefaultSignInAsAuthenticationType(cookieSchema);

            JwtSecurityTokenHandler.DefaultInboundClaimTypeMap = new Dictionary<string, string>();

             app.UseCookieAuthentication(new CookieAuthenticationOptions
            {
                AuthenticationType = cookieSchema,
                LoginPath          = new PathString("/Account/Login"),
                CookieName         = "ssodemo-auth",
                CookiePath         = "/",
                CookieSameSite     = SameSiteMode.None,
                
                CookieSecure       = CookieSecureOption.Always,
                ExpireTimeSpan     = TimeSpan.FromMinutes(120),

                Provider = new CookieAuthenticationProvider
                {
                    OnResponseSignIn = ctx =>
                    {
                        ctx.CookieOptions.Expires = DateTime.UtcNow.AddMinutes(120);
                        ctx.Properties.IsPersistent = true;
                        ctx.Properties.AllowRefresh  = true;
                        ctx.Properties.ExpiresUtc    = DateTimeOffset.UtcNow.AddMinutes(120);
                    },
                    OnValidateIdentity = ctx => Task.FromResult(0)
                }
            });

           app.UseOpenIdConnectAuthentication(new OpenIdConnectAuthenticationOptions
            {
                
                AuthenticationType = ConfigurationManager.AppSettings["SsoAuthenticationType"],

                AuthenticationMode = AuthenticationMode.Passive,

                ClientId     = ConfigurationManager.AppSettings["SsoClientId"],
                ClientSecret = ConfigurationManager.AppSettings["SsoClientSecret"],
                Authority    = ConfigurationManager.AppSettings["SsoBaseUrl"],
                Scope        = ConfigurationManager.AppSettings["SsoScope"],

                ResponseType = "code id_token",

                RedirectUri           = ConfigurationManager.AppSettings["SsoRedirectUri"],
                PostLogoutRedirectUri = ConfigurationManager.AppSettings["SsoRedirectUri"],

                CallbackPath = new PathString("/"),

                SignInAsAuthenticationType = cookieSchema,

                UseTokenLifetime = false,

                Notifications = new OpenIdConnectAuthenticationNotifications
                {
                    AuthorizationCodeReceived = n =>
                    {
                        var ssoPm = (n != null) ? n.ProtocolMessage : null;
                        var ssoCodeLen = (n != null && n.Code != null) ? n.Code.Length : 0;
                        var ssoClientId = (ssoPm != null) ? ssoPm.ClientId : null;
                        var ssoRedirect = (ssoPm != null) ? ssoPm.RedirectUri : null;
                        System.Diagnostics.Trace.TraceInformation(
                            string.Format("SSO OIDC AuthorizationCodeReceived. code_len={0}; client_id={1}; redirect_uri={2}",
                            ssoCodeLen, ssoClientId, ssoRedirect));

                        n.AuthenticationTicket.Identity.AddClaim(
                            new System.Security.Claims.Claim("sso_type", "custom_sso"));

                        if (n.ProtocolMessage != null && !string.IsNullOrEmpty(n.ProtocolMessage.IdToken))
                            n.AuthenticationTicket.Identity.AddClaim(
                                new System.Security.Claims.Claim("id_token", n.ProtocolMessage.IdToken));

                        return Task.FromResult(0);
                    },

                     RedirectToIdentityProvider = n =>
                    {
                        var ssoPm = (n != null) ? n.ProtocolMessage : null;
                        var ssoRequestType = (ssoPm != null) ? ssoPm.RequestType.ToString() : null;
                        var ssoIssuer = (ssoPm != null) ? ssoPm.IssuerAddress : null;
                        var ssoRedirect = (ssoPm != null) ? ssoPm.RedirectUri : null;
                        var ssoClientId = (ssoPm != null) ? ssoPm.ClientId : null;
                        System.Diagnostics.Trace.TraceInformation(
                            string.Format("SSO OIDC RedirectToIdentityProvider. request_type={0}; issuer={1}; redirect_uri={2}; client_id={3}",
                            ssoRequestType, ssoIssuer, ssoRedirect, ssoClientId));
                        

                        if (ssoPm != null && ssoPm.RequestType == OpenIdConnectRequestType.Logout)
                        {
                            var ssoAuth = (n.OwinContext != null) ? n.OwinContext.Authentication : null;
                            var ssoUser = (ssoAuth != null) ? ssoAuth.User : null;
                            var ssoIdTokenClaim = (ssoUser != null) ? ssoUser.FindFirst("id_token") : null;
                            var idTokenHint = (ssoIdTokenClaim != null) ? ssoIdTokenClaim.Value : null;
                            if (!string.IsNullOrWhiteSpace(idTokenHint))
                            {
                                ssoPm.IdTokenHint = idTokenHint;
                                ssoPm.PostLogoutRedirectUri = n.Options.PostLogoutRedirectUri;
                            }
                        }

                        var ssoAuth2 = (n.OwinContext != null) ? n.OwinContext.Authentication : null;
                        var ssoChallenge = (ssoAuth2 != null) ? ssoAuth2.AuthenticationResponseChallenge : null;
                        var props = (ssoChallenge != null) ? ssoChallenge.Properties : null;
                        if (props != null && props.Dictionary.ContainsKey("acr_values"))
                            ssoPm.SetParameter("acr_values",
                                props.Dictionary["acr_values"]);

                        return Task.FromResult(0);
                    },

                     AuthenticationFailed = ctx =>
                    {
                        var ssoPm = (ctx != null) ? ctx.ProtocolMessage : null;
                        var ssoError = (ssoPm != null) ? ssoPm.Error : null;
                        var ssoDesc = (ssoPm != null) ? ssoPm.ErrorDescription : null;
                        var ssoEx = (ctx != null) ? ctx.Exception : null;
                        System.Diagnostics.Trace.TraceError(
                            string.Format("SSO OIDC AuthenticationFailed. error={0}; desc={1}; ex={2}",
                            ssoError, ssoDesc, ssoEx));
                        ctx.HandleResponse();
                        ctx.Response.Redirect("/Account/Login?error=sso_failed");
                        return Task.FromResult(0);
                    }
                }
            });

           app.UseOpenIdConnectAuthentication(new OpenIdConnectAuthenticationOptions
            {
                AuthenticationType = ConfigurationManager.AppSettings["EntraAuthenticationType"],
                AuthenticationMode = AuthenticationMode.Passive,

                ClientId     = ConfigurationManager.AppSettings["EntraClientId"],
                ClientSecret = ConfigurationManager.AppSettings["EntraClientSecret"],
                Authority    = ConfigurationManager.AppSettings["EntraAuthority"],
                Scope        = "openid profile email offline_access",
                ResponseType = "code id_token",

                CallbackPath          = new PathString("/signin-oidc"),
                RedirectUri           = ConfigurationManager.AppSettings["EntraRedirectUri"],
                PostLogoutRedirectUri = ConfigurationManager.AppSettings["EntraPostLogoutRedirectUri"],

                SignInAsAuthenticationType = cookieSchema,
                UseTokenLifetime           = false,

                TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true,
                    ValidAudience  = ConfigurationManager.AppSettings["EntraClientId"]
                },

                Notifications = new OpenIdConnectAuthenticationNotifications
                {
                   
                    AuthorizationCodeReceived = async n =>
                    {
                        var entraPm = (n != null) ? n.ProtocolMessage : null;
                        var entraCodeLen = (n != null && n.Code != null) ? n.Code.Length : 0;
                        var entraClientId = (entraPm != null) ? entraPm.ClientId : null;
                        var entraRedirect = (entraPm != null) ? entraPm.RedirectUri : null;
                        System.Diagnostics.Trace.TraceInformation(
                            string.Format("Entra OIDC AuthorizationCodeReceived. code_len={0}; client_id={1}; redirect_uri={2}",
                            entraCodeLen, entraClientId, entraRedirect));

                        n.AuthenticationTicket.Identity.AddClaim(
                            new System.Security.Claims.Claim("sso_type", "azure_entra"));

                        try
                        {
                            n = await EntraAuthCodeHandler.GenerateAuthenticationTicket(
                                n,
                                n.Options.SignInAsAuthenticationType,
                                "preferred_username",
                                "role");
                        }
                        catch (Exception ex)
                        {
                            System.Diagnostics.Trace.TraceError("Entra ticket generation failed: " + ex);
                            n.HandleResponse();
                            n.OwinContext.Response.Redirect("/");
                        }
                    },

                    RedirectToIdentityProvider = n =>
                    {
                        var entraPm = (n != null) ? n.ProtocolMessage : null;
                        var entraRequestType = (entraPm != null) ? entraPm.RequestType.ToString() : null;
                        var entraIssuer = (entraPm != null) ? entraPm.IssuerAddress : null;
                        var entraRedirect = (entraPm != null) ? entraPm.RedirectUri : null;
                        var entraClientId = (entraPm != null) ? entraPm.ClientId : null;
                        System.Diagnostics.Trace.TraceInformation(
                            string.Format("Entra OIDC RedirectToIdentityProvider. request_type={0}; issuer={1}; redirect_uri={2}; client_id={3}",
                            entraRequestType, entraIssuer, entraRedirect, entraClientId));

                        if (entraPm != null && entraPm.RequestType == OpenIdConnectRequestType.Logout)
                        {
                            var entraAuth = (n.OwinContext != null) ? n.OwinContext.Authentication : null;
                            var entraUser = (entraAuth != null) ? entraAuth.User : null;
                            var entraIdTokenClaim = (entraUser != null) ? entraUser.FindFirst("id_token") : null;
                            var idTokenHint = (entraIdTokenClaim != null) ? entraIdTokenClaim.Value : null;
                            if (!string.IsNullOrWhiteSpace(idTokenHint))
                            {
                                entraPm.IdTokenHint = idTokenHint;
                                entraPm.PostLogoutRedirectUri = n.Options.PostLogoutRedirectUri;
                            }
                        }

                        return Task.FromResult(0);
                    },

                    AuthenticationFailed = ctx =>
                    {
                        var entraPm = (ctx != null) ? ctx.ProtocolMessage : null;
                        var entraError = (entraPm != null) ? entraPm.Error : null;
                        var entraDesc = (entraPm != null) ? entraPm.ErrorDescription : null;
                        var entraEx = (ctx != null) ? ctx.Exception : null;
                        System.Diagnostics.Trace.TraceError(
                            string.Format("Entra OIDC AuthenticationFailed. error={0}; desc={1}; ex={2}",
                            entraError, entraDesc, entraEx));
                        ctx.HandleResponse();
                        ctx.Response.Redirect("/Account/Login?error=entra_failed");
                        return Task.FromResult(0);
                    }
                }
            });

        }

    }
}
