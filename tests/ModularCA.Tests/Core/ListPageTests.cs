using ModularCA.Core;
using Xunit;

namespace ModularCA.Tests.Core;

/// <summary>
/// The <c>page</c> and <c>pageSize</c> parameters of the paged lists: a page below 1 is the first,
/// the page size is held between 1 and the list's ceiling, and a page past any list the instance
/// could hold is empty instead of wrapping the row offset round to the first page.
/// </summary>
public class ListPageTests
{
    private static readonly int[] Rows = Enumerable.Range(1, 10).ToArray();

    [Fact]
    public void Reads_page_and_page_size_as_the_lists_do()
    {
        var w = ListPage.Of(0, 0);
        Assert.Equal((1, 1), (w.Page, w.PageSize));
        w = ListPage.Of(-5, 100_000);
        Assert.Equal((1, ListPage.DefaultMaxPageSize), (w.Page, w.PageSize));
        w = ListPage.Of(3, 1000, maxPageSize: 200);
        Assert.Equal((3, 200), (w.Page, w.PageSize));
        Assert.Equal(400, w.Skip);
    }

    [Fact]
    public void Pages_a_query_and_a_list_alike()
    {
        var w = ListPage.Of(2, 3);
        Assert.Equal(new[] { 4, 5, 6 }, w.Apply(Rows.AsQueryable()).ToArray());
        Assert.Equal(new[] { 4, 5, 6 }, w.Apply(Rows.AsEnumerable()).ToArray());
        Assert.Empty(ListPage.Of(5, 3).Apply(Rows.AsQueryable()));
        Assert.Equal(4, ListPage.Of(1, 3).TotalPages(10));
        Assert.Equal(0, ListPage.Of(1, 3).TotalPages(0));
    }

    [Fact]
    public void A_page_whose_offset_overflows_is_empty_not_the_first()
    {
        var w = ListPage.Of(int.MaxValue, 100);
        Assert.Null(w.Skip);
        Assert.Empty(w.Apply(Rows.AsQueryable()));
        Assert.Empty(w.Apply(Rows.AsEnumerable()));
        // The largest page that still fits is paged, not refused.
        var edge = ListPage.Of(int.MaxValue / 100 + 1, 100);
        Assert.NotNull(edge.Skip);
        Assert.Empty(edge.Apply(Rows.AsQueryable()));
    }

    [Fact]
    public void A_default_value_pages_as_page_one_of_one_row()
    {
        var w = default(ListPage);
        Assert.Equal(0, w.Skip);
        Assert.Equal(new[] { 1 }, w.Apply(Rows.AsQueryable()).ToArray());
    }
}
