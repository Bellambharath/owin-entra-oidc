using System;
using System.Collections.Generic;
using System.Configuration;
using System.Web;
using System.Web.Mvc;

using Microsoft.Owin.Security;
using Microsoft.Owin.Security.Cookies;

namespace SsoDemo.Controllers
{
    public class AccountController : Controller
    {
       
        private IAuthenticationManager AuthManager
        {
            get { return HttpContext.GetOwinContext().Authentication; }
        }


       
        [AllowAnonymous]
        public ActionResult Login(string error = null)
        {
            if (User.Identity.IsAuthenticated)
                return RedirectToAction("Index", "Home");

            System.Diagnostics.Trace.TraceInformation(
                string.Format("Login GET. error={0}; isAuthenticated={1}",
                error ?? "(none)",
                (User != null && User.Identity != null && User.Identity.IsAuthenticated)));
            ViewBag.Error = error;
            return View();
        }


       
        [AllowAnonymous]
        [OutputCache(VaryByParam = "*", Duration = 0, NoStore = true)]
        public HttpUnauthorizedResult SSOLogin(
            string idp         = null,
            string redirectUri = null,
            string LoginChoice = "sso")
        {
           
            if (string.IsNullOrWhiteSpace(redirectUri))
                redirectUri = "/";

            LoginChoice = (LoginChoice ?? "sso").ToLower();

           
            string authenticationType = LoginChoice == "sso"
                ? ConfigurationManager.AppSettings["SsoAuthenticationType"]
                : ConfigurationManager.AppSettings["EntraAuthenticationType"];

            System.Diagnostics.Trace.TraceInformation(
                string.Format("SSOLogin: choice={0}; idp={1}; redirectUri={2}; scheme={3}",
                LoginChoice,
                idp ?? "(none)",
                redirectUri,
                authenticationType));

           
            var authProps = new AuthenticationProperties { RedirectUri = redirectUri };

            
            var authIdentity = AuthManager.User != null
                ? AuthManager.User.Identity as System.Security.Claims.ClaimsIdentity
                : null;
            var cookieScheme = (authIdentity != null ? authIdentity.AuthenticationType : null)
                ?? ConfigurationManager.AppSettings["CookieSchema"];

            AuthManager.SignOut(cookieScheme);

            System.Diagnostics.Trace.TraceInformation(
                string.Format("SSOLogin: Challenge issued. cookieScheme={0}; redirectUri={1}",
                cookieScheme,
                authProps.RedirectUri));

           
            AuthManager.Challenge(authProps, authenticationType);
            return new HttpUnauthorizedResult();
        }


        [HttpPost]
        [ValidateAntiForgeryToken]
        [OutputCache(VaryByParam = "*", Duration = 0, NoStore = true)]
        public void Logout()
        {
            try
            {
                var returnUrl = Url.Action("Login", "Account", null, Request.Url.Scheme);

                
                var ci = (User != null) ? User.Identity as System.Security.Claims.ClaimsIdentity : null;
                var idpClaim = (ci != null) ? ci.FindFirst("sso_type") : null;
                var idpSource = (idpClaim != null) ? idpClaim.Value : null;
                var isEntra   = string.Equals(idpSource, "azure_entra",
                                              StringComparison.OrdinalIgnoreCase);

                var cookieScheme    = ConfigurationManager.AppSettings["CookieSchema"];
                var entraScheme     = ConfigurationManager.AppSettings["EntraAuthenticationType"];
                var customSsoScheme = ConfigurationManager.AppSettings["SsoAuthenticationType"];

                var props = new AuthenticationProperties { RedirectUri = returnUrl };

                
                
                if (isEntra)
                {
                    AuthManager.SignOut(props, entraScheme, cookieScheme);
                    System.Diagnostics.Trace.TraceInformation(
                        string.Format("Logout: isEntra=true; cookie={0}; oidc={1}; redirect={2}",
                        cookieScheme, entraScheme, returnUrl));
                }
                else
                {
                    AuthManager.SignOut(props, customSsoScheme, cookieScheme);
                    System.Diagnostics.Trace.TraceInformation(
                        string.Format("Logout: isEntra=false; cookie={0}; oidc={1}; redirect={2}",
                        cookieScheme, customSsoScheme, returnUrl));
                }
            }
            catch (Exception ex)
            {
                
                Console.WriteLine ("Logout failed: " + ex.Message);
                var cookieScheme = ConfigurationManager.AppSettings["CookieSchema"];
                AuthManager.SignOut(cookieScheme);
                Response.Redirect("/Account/Login");
            }
        }
    }
}
