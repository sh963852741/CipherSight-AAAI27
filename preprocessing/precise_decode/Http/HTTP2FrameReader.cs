using PreciseDecode.Core;
using PreciseDecode.TLS;
using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Text;

namespace PreciseDecode.HTTP
{
    internal static class HTTP2FrameReader
    {
        public const int FrameHeaderLength = 9;
        public static readonly byte[] ConnectionPreface = Encoding.ASCII.GetBytes("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        public static bool AssertParseClientPreface(SequenceReader<byte> reader) => reader.IsNext(ConnectionPreface);

        public static ParseResult ParseFrame(ref SequenceReader<byte> reader, out List<Http2Frame> frames)
        {
            ParseResult result = 0;
            frames = [];
            while (reader.Remaining > 0)
            {
                if (reader.Remaining < FrameHeaderLength)
                    return ParseResult.Success | ParseResult.NeedMoreData | result;

                // 帧头: Length(3) || Type(1) || Flags(1) || Reserved(1bit) + StreamId(31bit)
                reader.TryReadUInt24BigEndian(out int frameBodyLength);
                reader.TryRead(out byte typeByte);
                Http2FrameType type = (Http2FrameType)typeByte;
                reader.TryRead(out byte flagsByte);
                Http2FrameFlags flags = (Http2FrameFlags)flagsByte;
                reader.TryReadUInt32BigEndian(out uint streamId);
                byte reserved = (byte)(streamId >> 31);
                streamId &= 0x7FFFFFFF;

                int totalFrameLength = FrameHeaderLength + frameBodyLength;
                if (reader.Remaining < frameBodyLength)
                {
                    reader.Rewind(FrameHeaderLength);
                    return ParseResult.Success | ParseResult.NeedMoreData | result; // 帧不完整
                }

                reader.TryReadExact(frameBodyLength, out ReadOnlySequence<byte> payload);

                var frame = new Http2Frame
                {
                    Length = frameBodyLength,
                    Type = type,
                    Flags = flags,
                    StreamId = streamId,
                    Payload = payload,
                };

                frames.Add(frame);
                result |= ParseResult.HasPDU;
            }

            return ParseResult.Success;
        }


    }
}
