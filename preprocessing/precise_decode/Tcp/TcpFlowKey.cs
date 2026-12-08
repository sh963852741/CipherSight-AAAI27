using System.Net;

namespace PreciseDecode.TCP
{
    /// <summary>
    /// TCP 流标识。对称比较：(A,B) == (B,A)。
    /// 这是一个四元组（源 IP、源端口、目的 IP、目的端口）的无序版本。
    /// </summary>
    internal sealed class TCPFlowKey(IPEndPoint a, IPEndPoint b) : IEquatable<TCPFlowKey>
    {
        public IPEndPoint EndpointA { get; } = a;
        public IPEndPoint EndpointB { get; } = b;

        public bool Equals(TCPFlowKey? other)
        {
            if (other is null) return false;
            return (EndpointA.Equals(other.EndpointA) && EndpointB.Equals(other.EndpointB))
                || (EndpointA.Equals(other.EndpointB) && EndpointB.Equals(other.EndpointA));
        }

        public override bool Equals(object? obj) => Equals(obj as TCPFlowKey);

        public override int GetHashCode()
        {
            int h1 = EndpointA.GetHashCode();
            int h2 = EndpointB.GetHashCode();
            return HashCode.Combine(Math.Min(h1, h2), Math.Max(h1, h2));
        }
    }
}
