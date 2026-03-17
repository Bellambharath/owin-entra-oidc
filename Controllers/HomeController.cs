using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Web.Mvc;

namespace SsoDemo.Controllers
{
    [Authorize]
    public class HomeController : Controller
    {
     
        public ActionResult Index()
        {
            return View();
        }

       
        public ActionResult Dashboard()
        {
            var identity = User.Identity as System.Security.Claims.ClaimsIdentity;
            var claims = (identity != null)
                ? identity.Claims.ToList()
                : new List<Claim>();
            ViewBag.Claims = claims;
            return View();
        }
    }
}
