using Microsoft.AspNetCore.Mvc;

public class C : ControllerBase
{
    public IActionResult Go(string url)
    {
        // ruleid: mrsecscan.csharp.open-redirect
        return Redirect(url);
    }

    public IActionResult Safe(string url)
    {
        if (Url.IsLocalUrl(url))
        {
            // ok: mrsecscan.csharp.open-redirect
            return Redirect(url);
        }

        return BadRequest();
    }

    public IActionResult Local(string url)
    {
        // ok: mrsecscan.csharp.open-redirect
        return LocalRedirect(url);
    }
}
