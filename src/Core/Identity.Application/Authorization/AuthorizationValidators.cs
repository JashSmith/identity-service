using FluentValidation;
using Identity.Contracts.Authorization;

namespace Identity.Application.Authorization;

/// <summary>Rules shared by the authorization requests.</summary>
internal static class AccessRules
{
    /// <summary>Slug and claim/scope keys: lowercase letters, digits and single separators.</summary>
    public const string Key = "^[a-z0-9]+([._-][a-z0-9]+)*$";

    /// <summary>Names people type: letters (any script), digits, spaces and a few separators.</summary>
    public const string Name = @"^[\p{L}\p{N}][\p{L}\p{N} _.\-]*$";

    public static readonly string[] ValueTypes = ["String", "Number", "Boolean", "Date"];
}

/// <summary>Validates a request to register an application.</summary>
public sealed class CreateAccessApplicationRequestValidator : AbstractValidator<CreateAccessApplicationRequest>
{
    public CreateAccessApplicationRequestValidator()
    {
        RuleFor(x => x.Slug).NotEmpty().Length(2, 64).Matches(AccessRules.Key)
            .WithMessage("Slug must be lowercase letters, digits and single . _ or - separators.");
        RuleFor(x => x.Name).NotEmpty().Length(2, 200);
        RuleFor(x => x.Description).MaximumLength(1000);
        RuleFor(x => x.Type).Must(AccessApplicationTypes.IsKnown)
            .WithMessage("Type must be Service, Web or Mcp.");
        RuleFor(x => x.KeycloakClientId).NotEmpty().MaximumLength(200);
    }
}

/// <summary>Validates a request to register permissions.</summary>
public sealed class RegisterPermissionsRequestValidator : AbstractValidator<RegisterPermissionsRequest>
{
    public RegisterPermissionsRequestValidator()
    {
        RuleFor(x => x.ApplicationSlug).NotEmpty().MaximumLength(64);
        RuleFor(x => x.Permissions).NotNull().Must(p => p.Count is > 0 and <= 2000)
            .WithMessage("A manifest must declare between 1 and 2000 permissions.");
        RuleForEach(x => x.Permissions).NotEmpty().MaximumLength(200);
        RuleFor(x => x.Permissions).Must(p => p.Distinct(StringComparer.Ordinal).Count() == p.Count)
            .WithMessage("A permission must appear once.");
    }
}

/// <summary>Validates a request to create a business role.</summary>
public sealed class CreateAccessRoleRequestValidator : AbstractValidator<CreateAccessRoleRequest>
{
    public CreateAccessRoleRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().Length(3, 150).Matches(AccessRules.Name);
        RuleFor(x => x.Description).MaximumLength(1000);
        RuleForEach(x => x.Permissions).MaximumLength(200);
    }
}

/// <summary>Validates a request to change a role.</summary>
public sealed class UpdateAccessRoleRequestValidator : AbstractValidator<UpdateAccessRoleRequest>
{
    public UpdateAccessRoleRequestValidator() => RuleFor(x => x.Description).MaximumLength(1000);
}

/// <summary>Validates a request that makes a role's permissions exact.</summary>
public sealed class SetRolePermissionsRequestValidator : AbstractValidator<SetRolePermissionsRequest>
{
    public SetRolePermissionsRequestValidator()
    {
        RuleFor(x => x.Permissions).NotNull().Must(p => p.Count <= 2000);
        RuleForEach(x => x.Permissions).NotEmpty().MaximumLength(200);
    }
}

/// <summary>Validates a role's scope policy.</summary>
public sealed class SetRoleScopePolicyRequestValidator : AbstractValidator<SetRoleScopePolicyRequest>
{
    public SetRoleScopePolicyRequestValidator()
    {
        RuleFor(x => x.Required).NotNull().Must(k => k.Count <= 50);
        RuleFor(x => x.Allowed).NotNull().Must(k => k.Count <= 50);
        RuleForEach(x => x.Required).NotEmpty().MaximumLength(100);
        RuleForEach(x => x.Allowed).NotEmpty().MaximumLength(100);
    }
}

/// <summary>Validates a request to create a group.</summary>
public sealed class CreateAccessGroupRequestValidator : AbstractValidator<CreateAccessGroupRequest>
{
    public CreateAccessGroupRequestValidator()
    {
        RuleFor(x => x.Name).NotEmpty().Length(2, 150).Matches(AccessRules.Name);
        RuleFor(x => x.Description).MaximumLength(1000);
        RuleForEach(x => x.Roles).MaximumLength(150);
    }
}

/// <summary>Validates a request to change a group.</summary>
public sealed class UpdateAccessGroupRequestValidator : AbstractValidator<UpdateAccessGroupRequest>
{
    public UpdateAccessGroupRequestValidator()
    {
        RuleFor(x => x.Name).Length(2, 150).Matches(AccessRules.Name).When(x => x.Name is not null);
        RuleFor(x => x.Description).MaximumLength(1000);
    }
}

/// <summary>Validates a request that makes a group's roles exact.</summary>
public sealed class SetGroupRolesRequestValidator : AbstractValidator<SetGroupRolesRequest>
{
    public SetGroupRolesRequestValidator()
    {
        RuleFor(x => x.Roles).NotNull().Must(r => r.Count <= 200);
        RuleForEach(x => x.Roles).NotEmpty().MaximumLength(150);
    }
}

/// <summary>Validates a request to define a claim.</summary>
public sealed class CreateAccessClaimRequestValidator : AbstractValidator<CreateAccessClaimRequest>
{
    public CreateAccessClaimRequestValidator()
    {
        RuleFor(x => x.Key).NotEmpty().Length(2, 100).Matches(AccessRules.Key);
        RuleFor(x => x.ValueType).Must(t => AccessRules.ValueTypes.Contains(t))
            .WithMessage("ValueType must be String, Number, Boolean or Date.");
        RuleFor(x => x.Description).MaximumLength(1000);
    }
}

/// <summary>Validates a claim value request.</summary>
public sealed class SetClaimValuesRequestValidator : AbstractValidator<SetClaimValuesRequest>
{
    public SetClaimValuesRequestValidator()
    {
        RuleFor(x => x.Key).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Values).NotNull().Must(v => v.Count <= 50);
        RuleForEach(x => x.Values).MaximumLength(500);
    }
}

/// <summary>Validates a request to define a data scope.</summary>
public sealed class CreateAccessScopeRequestValidator : AbstractValidator<CreateAccessScopeRequest>
{
    public CreateAccessScopeRequestValidator()
    {
        RuleFor(x => x.Key).NotEmpty().Length(2, 100).Matches(AccessRules.Key);
        RuleFor(x => x.DisplayName).NotEmpty().Length(1, 200);
        RuleFor(x => x.Description).MaximumLength(1000);
        RuleFor(x => x.ValueType).Must(t => AccessRules.ValueTypes.Contains(t))
            .WithMessage("ValueType must be String, Number, Boolean or Date.");
        RuleForEach(x => x.Resources).NotEmpty().MaximumLength(100);
    }
}

/// <summary>Validates a request to change a data scope.</summary>
public sealed class UpdateAccessScopeRequestValidator : AbstractValidator<UpdateAccessScopeRequest>
{
    public UpdateAccessScopeRequestValidator()
    {
        RuleFor(x => x.DisplayName).Length(1, 200).When(x => x.DisplayName is not null);
        RuleFor(x => x.Description).MaximumLength(1000);
    }
}

/// <summary>Validates a scope value request.</summary>
public sealed class SetScopeValuesRequestValidator : AbstractValidator<SetScopeValuesRequest>
{
    public SetScopeValuesRequestValidator()
    {
        RuleFor(x => x.Key).NotEmpty().MaximumLength(100);
        RuleFor(x => x.Values).NotNull().Must(v => v.Count <= 50);
        RuleForEach(x => x.Values).MaximumLength(256);
    }
}
