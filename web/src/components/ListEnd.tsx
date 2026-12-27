/** The end of a long list. A list that stops without a word looks complete. */
export function ListEnd({ more, tooMany, most = 1000, onMore }: { more: boolean; tooMany: boolean; most?: number; onMore: () => void }) {
  if (more) {
    return (
      <button type="button" onClick={onMore} className="w-full cursor-pointer border-t border-slate-200 px-5 py-3 text-left text-sm font-medium text-teal-800 hover:bg-slate-50 focus-visible:-outline-offset-2">
        Show more
      </button>
    );
  }
  if (!tooMany) return null;
  return <p className="border-t border-slate-200 px-5 py-3 text-sm text-slate-700">There are more than {most}. Search or filter to see the others.</p>;
}
