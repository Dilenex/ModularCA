namespace ModularCA.Core;

/// <summary>
/// The <c>page</c> and <c>pageSize</c> query parameters of the paged list endpoints: a page below 1
/// is the first, the page size is held between 1 and the endpoint's ceiling, and a page lying past
/// any list the instance could hold comes back empty instead of overflowing the row offset.
/// </summary>
public readonly struct ListPage
{
    /// <summary>The page size ceiling of an endpoint that names none of its own.</summary>
    public const int DefaultMaxPageSize = 100;

    private ListPage(int page, int pageSize)
    {
        Page = page;
        PageSize = pageSize;
    }

    /// <summary>The 1-based page, as the endpoint answers it.</summary>
    public int Page { get; }

    /// <summary>The rows per page, as the endpoint answers it.</summary>
    public int PageSize { get; }

    /// <summary>Reads <paramref name="page"/> and <paramref name="pageSize"/> as the paged lists do.</summary>
    public static ListPage Of(int page, int pageSize, int maxPageSize = DefaultMaxPageSize)
        => new(Math.Max(1, page), Math.Clamp(pageSize, 1, Math.Max(1, maxPageSize)));

    /// <summary>The rows before this page, or null when that number does not fit a row offset.</summary>
    public int? Skip
    {
        get
        {
            var skip = (long)(Math.Max(1, Page) - 1) * Math.Max(1, PageSize);
            return skip > int.MaxValue ? null : (int)skip;
        }
    }

    /// <summary>The number of pages <paramref name="total"/> rows fill.</summary>
    public int TotalPages(int total) => (int)Math.Ceiling(total / (double)Math.Max(1, PageSize));

    /// <summary>This page of <paramref name="source"/>, which must already be in a total order.</summary>
    public IQueryable<T> Apply<T>(IQueryable<T> source)
        => Skip is int skip ? source.Skip(skip).Take(Math.Max(1, PageSize)) : source.Take(0);

    /// <summary>This page of <paramref name="source"/>, which must already be in a total order.</summary>
    public IEnumerable<T> Apply<T>(IEnumerable<T> source)
        => Skip is int skip ? source.Skip(skip).Take(Math.Max(1, PageSize)) : [];
}
