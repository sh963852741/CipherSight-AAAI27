using PreciseDecode.Core;

namespace PreciseDecode.HTTP
{
    /// <summary>
    /// HTTP 解析器接口（策略模式）。
    /// 不同版本的 HTTP（1.x、2）各自实现此接口。
    /// </summary>
    internal interface IHttpParser
    {
        /// <summary>
        /// 向解析器提供解密后的明文数据。
        /// </summary>
        /// <param name="data">TLS 解密后的明文字节。</param>
        /// <param name="direction">数据方向。</param>
        ParseResult Feed(ReadOnlyMemory<byte> data, int flowId, Direction direction);

        /// <summary>
        /// 获取当前已完成解析的 HTTP 消息。
        /// 调用后清空内部缓冲区中已返回的消息。
        /// </summary>
        IReadOnlyList<HttpMessage> GetCompletedMessages();

        /// <summary>
        /// 获取自上次调用以来产生的解析事件。
        /// 每个事件记录一个 HTTP 实体（H2 帧 / H1 消息）在解密流中的字节范围。
        /// 调用后清空内部已返回的事件。
        /// </summary>
        IReadOnlyList<HttpParseEvent> GetParseEvents();
    }
}
