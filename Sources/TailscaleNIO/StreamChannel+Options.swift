// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

extension StreamChannel {
	var syncOptions: any NIOSynchronousChannelOptions? { SynchronousOptions(channel: self) }

	struct SynchronousOptions: NIOSynchronousChannelOptions {
		let channel: StreamChannel

		func setOption<Option: ChannelOption>(
			_ option: Option,
			value: Option.Value
		) throws(ChannelError) {
			try channel.setOptionSync(option, value: value)
		}

		func getOption<Option: ChannelOption>(_ option: Option) throws(ChannelError) -> Option.Value {
			try channel.getOptionSync(option)
		}
	}

	func setOption<Option: ChannelOption>(
		_ option: Option,
		value: Option.Value
	) -> EventLoopFuture<Void> {
		eventLoop.submit { try self.setOptionSync(option, value: value) }
	}

	func getOption<Option: ChannelOption>(_ option: Option) -> EventLoopFuture<Option.Value> {
		eventLoop.submit { try self.getOptionSync(option) }
	}

	private func setOptionSync<Option: ChannelOption>(
		_ option: Option,
		value: Option.Value
	) throws(ChannelError) {
		eventLoop.preconditionInEventLoop()
		guard !state.value.closed else { throw .ioOnClosedChannel }
		switch option {
		case is ChannelOptions.Types.AutoReadOption:
			state.value.autoRead = value as! Bool
			if state.value.autoRead { pipeline.read() }
		case is ChannelOptions.Types.AllowRemoteHalfClosureOption:
			state.value.allowRemoteHalfClosure = value as! Bool
		case is ChannelOptions.Types.WriteBufferWaterMarkOption:
			let marks = value as! ChannelOptions.Types.WriteBufferWaterMark
			// NIO guarantees `1 <= low <= high`; the bridge adds only its byte limit.
			guard marks.low >= 1, marks.high >= marks.low, marks.high <= limits.pendingWriteBytes else {
				throw .operationUnsupported
			}
			state.value.watermarks = marks
			updateWritability()
		default:
			throw .operationUnsupported
		}
	}

	private func getOptionSync<Option: ChannelOption>(_ option: Option) throws(ChannelError) -> Option.Value {
		eventLoop.preconditionInEventLoop()
		switch option {
		case is ChannelOptions.Types.AutoReadOption:
			return state.value.autoRead as! Option.Value
		case is ChannelOptions.Types.AllowRemoteHalfClosureOption:
			return state.value.allowRemoteHalfClosure as! Option.Value
		case is ChannelOptions.Types.WriteBufferWaterMarkOption:
			return state.value.watermarks as! Option.Value
		default:
			throw .operationUnsupported
		}
	}
}
