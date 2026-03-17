using System;
using System.Diagnostics;
using System.IO;
using System.Web;
using System.Web.Helpers;
using System.Web.Mvc;
using System.Web.Routing;
using SsoDemo.App_Start;

namespace SsoDemo
{
    public class MvcApplication : HttpApplication
    {
        protected void Application_Start()
        {
            
            
            AntiForgeryConfig.UniqueClaimTypeIdentifier = "sub";

            
            var logPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "owin.log");
            bool hasListener = false;
            foreach (TraceListener l in Trace.Listeners)
            {
                if (string.Equals(l.Name, "owin", StringComparison.OrdinalIgnoreCase))
                {
                    hasListener = true;
                    break;
                }
            }
            if (!hasListener)
            {
                Trace.Listeners.Add(new TextWriterTraceListener(logPath, "owin"));
                Trace.AutoFlush = true;
            }
            Trace.TraceInformation("Application_Start: logging to " + logPath);

            AreaRegistration.RegisterAllAreas();
            FilterConfig.RegisterGlobalFilters(GlobalFilters.Filters);
            RouteConfig.RegisterRoutes(RouteTable.Routes);
        }
    }
}
