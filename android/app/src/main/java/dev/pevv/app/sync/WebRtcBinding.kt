package dev.pevv.app.sync

import android.content.Context
import dev.pevv.app.core.P2p
import dev.pevv.app.core.RtcChannel
import dev.pevv.app.core.RtcFactory
import dev.pevv.app.core.RtcPeer
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeoutOrNull
import org.webrtc.DataChannel
import org.webrtc.IceCandidate
import org.webrtc.MediaConstraints
import org.webrtc.MediaStream
import org.webrtc.PeerConnection
import org.webrtc.PeerConnectionFactory
import org.webrtc.SdpObserver
import org.webrtc.SessionDescription
import java.nio.ByteBuffer

/**
 * The direct sync lane's transport: libwebrtc (io.getstream:stream-webrtc-android, Apache-2.0), bound to the link's [RtcPeer] and
 * [RtcChannel] seams. No ICE servers at all, so only host candidates are gathered. Nothing in this file runs in unit tests: the
 * protocol is tested against an in-memory pair (DirectLinkTest.kt); this file only adapts the library's callbacks to it.
 */
object WebRtcBinding {
    @Volatile
    private var factory: PeerConnectionFactory? = null

    /** The process-wide factory, made on first use. Throws when the native library cannot load. */
    @Synchronized
    private fun connectionFactory(app: Context): PeerConnectionFactory {
        factory?.let { return it }
        PeerConnectionFactory.initialize(
            PeerConnectionFactory.InitializationOptions.builder(app.applicationContext).createInitializationOptions(),
        )
        return PeerConnectionFactory.builder().createPeerConnectionFactory().also { factory = it }
    }

    /** Makes a fresh peer connection per link. A failure to load libwebrtc surfaces as `no-webrtc` in the link. */
    fun rtcFactory(app: Context): RtcFactory = RtcFactory { Peer(connectionFactory(app)) }

    private class Peer(factory: PeerConnectionFactory) : RtcPeer {
        private val gathered = CompletableDeferred<Unit>()
        @Volatile
        override var onDataChannel: ((RtcChannel) -> Unit)? = null
        @Volatile
        override var onFailed: (() -> Unit)? = null

        private val pc: PeerConnection = factory.createPeerConnection(
            PeerConnection.RTCConfiguration(emptyList<PeerConnection.IceServer>()).apply {
                sdpSemantics = PeerConnection.SdpSemantics.UNIFIED_PLAN
                continualGatheringPolicy = PeerConnection.ContinualGatheringPolicy.GATHER_ONCE
            },
            Observer(),
        ) ?: throw IllegalStateException("no peer connection")

        private inner class Observer : PeerConnection.Observer {
            override fun onIceGatheringChange(newState: PeerConnection.IceGatheringState?) {
                if (newState == PeerConnection.IceGatheringState.COMPLETE) gathered.complete(Unit)
            }

            override fun onConnectionChange(newState: PeerConnection.PeerConnectionState?) {
                if (newState == PeerConnection.PeerConnectionState.FAILED || newState == PeerConnection.PeerConnectionState.CLOSED) {
                    this@Peer.onFailed?.invoke()
                }
            }

            override fun onDataChannel(dataChannel: DataChannel?) {
                val dc = dataChannel ?: return
                this@Peer.onDataChannel?.invoke(PevvChannel(dc))
            }

            override fun onSignalingChange(newState: PeerConnection.SignalingState?) {}
            override fun onIceConnectionChange(newState: PeerConnection.IceConnectionState?) {}
            override fun onIceConnectionReceivingChange(receiving: Boolean) {}
            override fun onIceCandidate(candidate: IceCandidate?) {}
            override fun onIceCandidatesRemoved(candidates: Array<out IceCandidate>?) {}
            override fun onAddStream(stream: MediaStream?) {}
            override fun onRemoveStream(stream: MediaStream?) {}
            override fun onRenegotiationNeeded() {}
        }

        override fun createDataChannel(label: String): RtcChannel = PevvChannel(pc.createDataChannel(label, DataChannel.Init().apply { ordered = true }))

        override suspend fun makeOffer() {
            val offer = createDescription { pc.createOffer(it, MediaConstraints()) }
            setDescription { pc.setLocalDescription(it, offer) }
        }

        override suspend fun makeAnswer() {
            val answer = createDescription { pc.createAnswer(it, MediaConstraints()) }
            setDescription { pc.setLocalDescription(it, answer) }
        }

        override suspend fun setRemoteOffer(sdp: String) =
            setDescription { pc.setRemoteDescription(it, SessionDescription(SessionDescription.Type.OFFER, sdp)) }

        override suspend fun setRemoteAnswer(sdp: String) =
            setDescription { pc.setRemoteDescription(it, SessionDescription(SessionDescription.Type.ANSWER, sdp)) }

        override suspend fun awaitGathered(ms: Long) {
            if (pc.iceGatheringState() == PeerConnection.IceGatheringState.COMPLETE) return
            withTimeoutOrNull(ms) { gathered.await() }
        }

        override fun localSdp(): String? = pc.localDescription?.description

        override fun close() {
            try {
                pc.close()
            } finally {
                pc.dispose()
            }
        }
    }

    /** Waits for a create call's SDP. A failure from the library ends the wait with its message. */
    private suspend fun createDescription(call: (SdpObserver) -> Unit): SessionDescription {
        val done = CompletableDeferred<SessionDescription>()
        call(object : SdpObserver {
            override fun onCreateSuccess(sdp: SessionDescription?) {
                if (sdp != null) done.complete(sdp) else done.completeExceptionally(IllegalStateException("no description"))
            }
            override fun onSetSuccess() {}
            override fun onCreateFailure(error: String?) {
                done.completeExceptionally(IllegalStateException(error ?: "create failed"))
            }
            override fun onSetFailure(error: String?) {}
        })
        return done.await()
    }

    /** Waits for a set call. A failure from the library throws, so the link can refuse the other side's description. */
    private suspend fun setDescription(call: (SdpObserver) -> Unit) {
        val done = CompletableDeferred<Unit>()
        call(object : SdpObserver {
            override fun onCreateSuccess(sdp: SessionDescription?) {}
            override fun onSetSuccess() {
                done.complete(Unit)
            }
            override fun onCreateFailure(error: String?) {}
            override fun onSetFailure(error: String?) {
                done.completeExceptionally(IllegalStateException(error ?: "set failed"))
            }
        })
        done.await()
    }

    /** One data channel. Incoming buffers are copied out in the callback, because the library frees them after it returns. */
    private class PevvChannel(private val dc: DataChannel) : RtcChannel {
        @Volatile
        override var onOpen: (() -> Unit)? = null
        @Volatile
        override var onText: ((String) -> Unit)? = null
        @Volatile
        override var onBinary: ((ByteArray) -> Unit)? = null
        @Volatile
        override var onClosed: (() -> Unit)? = null
        @Volatile
        override var onDrained: (() -> Unit)? = null

        private var disposed = false

        init {
            dc.registerObserver(object : DataChannel.Observer {
                override fun onBufferedAmountChange(previousAmount: Long) {
                    if (dc.bufferedAmount() <= P2p.BUFFER_LOW) this@PevvChannel.onDrained?.invoke()
                }

                override fun onStateChange() {
                    when (dc.state()) {
                        DataChannel.State.OPEN -> this@PevvChannel.onOpen?.invoke()
                        DataChannel.State.CLOSED -> this@PevvChannel.onClosed?.invoke()
                        else -> {}
                    }
                }

                override fun onMessage(buffer: DataChannel.Buffer?) {
                    val b = buffer ?: return
                    val data = ByteArray(b.data.remaining())
                    b.data.get(data)
                    if (b.binary) this@PevvChannel.onBinary?.invoke(data) else this@PevvChannel.onText?.invoke(String(data, Charsets.UTF_8))
                }
            })
        }

        override val isOpen: Boolean get() = dc.state() == DataChannel.State.OPEN

        override val bufferedAmount: Long get() = dc.bufferedAmount()

        override fun sendText(text: String): Boolean = dc.send(DataChannel.Buffer(ByteBuffer.wrap(text.toByteArray(Charsets.UTF_8)), false))

        override fun sendBinary(bytes: ByteArray): Boolean = dc.send(DataChannel.Buffer(ByteBuffer.wrap(bytes), true))

        override fun close() {
            if (disposed) return
            disposed = true
            try {
                dc.unregisterObserver()
                dc.close()
            } finally {
                dc.dispose()
            }
        }
    }
}
