namespace Identity.Application.Endpoints;

/// <summary>Resolves the bind password of an AD connection from its secret reference.</summary>
public interface IAdCredentialResolver
{
    /// <summary>
    /// Returns the bind password for <paramref name="bindPasswordRef"/> (a configuration key suffix),
    /// or a validation error when no reference is set or no secret exists for it.
    /// </summary>
    Result<string> Resolve(string? bindPasswordRef);
}
