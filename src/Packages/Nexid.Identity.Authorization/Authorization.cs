using Microsoft.AspNetCore.Authorization;

namespace Nexid.Identity.Authorization;

public sealed class PermissionRequirement(string permission) : IAuthorizationRequirement
{
    public string Permission { get; } = permission;
}