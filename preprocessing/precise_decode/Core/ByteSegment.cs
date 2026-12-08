using System;
using System.Buffers;
using System.Collections.Generic;
using System.Text;

namespace PreciseDecode.Core
{
    internal class ByteSegment : ReadOnlySequenceSegment<byte>
    {
        public ByteSegment(ReadOnlyMemory<byte> memory)
        {
            Memory = memory;
        }
        public ByteSegment Append(ReadOnlyMemory<byte> memory)
        {
            var segment = new ByteSegment(memory)
            {
                RunningIndex = RunningIndex + Memory.Length
            };

            Next = segment;
            return segment;
        }
    }
}
