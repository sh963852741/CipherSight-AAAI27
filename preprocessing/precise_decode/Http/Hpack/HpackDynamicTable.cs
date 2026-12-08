namespace PreciseDecode.HTTP.Hpack
{
    /// <summary>
    /// HPACK 动态表（RFC 7541 §2.3.2 / §4）。
    /// <para>
    /// 维护一个 FIFO 队列：最近插入的条目在前，超出 <see cref="MaxSize"/> 时从队尾驱逐。
    /// 单条条目大小计算为 <c>name.Length + value.Length + 32</c>（§4.1）。
    /// </para>
    /// <para>
    /// 与静态表组合后形成"统一索引空间"：1..61 为静态表，
    /// 62.. 为动态表（62 = 最近插入的条目）。
    /// </para>
    /// </summary>
    internal sealed class HpackDynamicTable
    {
        // 最近插入在前（index 0），最早插入在后。
        private readonly List<(string Name, string Value)> _entries = [];

        /// <summary>当前动态表最大容量（字节，由 SETTINGS_HEADER_TABLE_SIZE 控制）。</summary>
        public int MaxSize { get; private set; } = 4096;

        /// <summary>当前已占用容量。</summary>
        public int CurrentSize { get; private set; }

        /// <summary>当前动态表条目数。</summary>
        public int Count => _entries.Count;

        /// <summary>
        /// 调整动态表最大容量；若新容量小于当前占用，则按 FIFO 顺序逐出尾部条目直到满足。
        /// </summary>
        public void Resize(int newMaxSize)
        {
            if (newMaxSize < 0) newMaxSize = 0;
            MaxSize = newMaxSize;
            Evict();
        }

        /// <summary>
        /// 在表头插入一条新条目；若单条条目本身大于 <see cref="MaxSize"/>，
        /// 则按 RFC 7541 §4.4 清空整张动态表且不插入。
        /// </summary>
        public void Add(string name, string value)
        {
            int entrySize = EntrySize(name, value);
            if (entrySize > MaxSize)
            {
                _entries.Clear();
                CurrentSize = 0;
                return;
            }

            _entries.Insert(0, (name, value));
            CurrentSize += entrySize;
            Evict();
        }

        /// <summary>
        /// 按"统一索引空间"查询：传入的 <paramref name="index"/> 应为绝对索引
        /// （1..61 = 静态表，62.. = 动态表）。本方法只处理 ≥62 的动态部分；
        /// 越界返回 <see langword="null"/>。
        /// </summary>
        public (string Name, string Value)? Get(int index)
        {
            int dynIdx = index - 62;
            if (dynIdx < 0 || dynIdx >= _entries.Count) return null;
            return _entries[dynIdx];
        }

        /// <summary>清空动态表（连接关闭或重置时调用）。</summary>
        public void Clear()
        {
            _entries.Clear();
            CurrentSize = 0;
        }

        // ── 内部实现 ─────────────────────────────────────────────────────────

        private void Evict()
        {
            while (CurrentSize > MaxSize && _entries.Count > 0)
            {
                var (n, v) = _entries[^1];
                CurrentSize -= EntrySize(n, v);
                _entries.RemoveAt(_entries.Count - 1);
            }
        }

        private static int EntrySize(string name, string value) => name.Length + value.Length + 32;
    }
}
