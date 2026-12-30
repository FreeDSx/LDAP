<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace FreeDSx\Ldap\Protocol\Queue;

use FreeDSx\Asn1\Encoder\EncoderInterface;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Exception\PartialPduException;
use FreeDSx\Asn1\Helper\AttributeEntryDecoder;
use FreeDSx\Asn1\Helper\AttributeEntryMessage;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapMessage;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\LdapQueue;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\PartialMessageException;
use FreeDSx\Socket\Exception\WaitCancelledException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use FreeDSx\Socket\Queue\Message;
use FreeDSx\Socket\SocketPool;

/**
 * The LDAP Queue class for sending and receiving messages for clients.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ClientQueue extends LdapQueue
{
    private bool $shouldReconnect = false;

    /**
     * Whether the connection was upgraded with StartTLS.
     */
    private bool $isUpgraded = false;

    /**
     * Whether a connection upgraded with StartTLS failed and is kept closed until the caller closes it too.
     */
    private bool $isUpgradedConnectionLost = false;

    /**
     * Whether the caller closed the connection for good, which no later request reopens.
     */
    private bool $isClosedForGood = false;

    /**
     * The first message ID that an answer is still awaited for.
     */
    private int $firstAwaitedId = 0;

    /**
     * The first message ID that can be answered on the current connection.
     */
    private int $firstIdOnConnection = 0;

    /**
     * @throws ConnectionException
     */
    public function __construct(
        private readonly SocketPool $socketPool,
        private readonly ResponseMessageDecoder $messageDecoder,
        ?EncoderInterface $encoder = null,
        private readonly AttributeEntryDecoder $entryDecoder = new AttributeEntryDecoder(),
    ) {
        parent::__construct(
            $socketPool->connect(),
            $encoder,
        );
    }

    /**
     * @throws ProtocolException
     * @throws UnsolicitedNotificationException
     * @throws ConnectionException
     */
    public function getMessage(?int $id = null): LdapMessageResponse
    {
        // A response only arrives on the connection its request went out on, which closing it ended.
        if ($this->shouldReconnect || ($id !== null && $id < $this->firstIdOnConnection)) {
            throw new ConnectionException('The connection was closed while waiting for a response.');
        }

        $message = $this->getAndValidateMessage(null);
        while ($id !== null && $message->getMessageId() !== $id) {
            $this->closeUnlessLate(
                $message,
                $id,
            );
            $message = $this->getAndValidateMessage(null);
        }

        if (!$message instanceof LdapMessageResponse) {
            throw new ProtocolException(sprintf(
                'Expected an instance of LdapMessageResponse but got: %s',
                get_class($message),
            ));
        }

        return $message;
    }

    /**
     * Skips the answers to every request before this message ID, as nothing waits for them anymore.
     */
    public function skipAnswersBefore(int $messageId): void
    {
        $this->firstAwaitedId = $messageId;
    }

    /**
     * @throws ConnectionException
     * @throws EncoderException
     * @throws UnsolicitedNotificationException when the send failed since the server ended the session and said why.
     */
    public function sendMessage(LdapMessageRequest ...$messages): self
    {
        $this->initSocket();

        try {
            $this->sendLdapMessage($messages);
        } catch (WaitCancelledException|WriteTimeoutException $e) {
            // The server is still connected, and reading from it could wait again.
            throw $e;
        } catch (ConnectionException $e) {
            $this->throwPendingDisconnectNotice();

            throw $e;
        }

        return $this;
    }

    public function encrypt(): static
    {
        parent::encrypt();
        $this->isUpgraded = true;

        return $this;
    }

    /**
     * Closes the connection as the caller asked, so the next request opens a new one in the clear.
     */
    public function close(): void
    {
        parent::close();
        $this->shouldReconnect = true;
        $this->isUpgraded = false;
        $this->isUpgradedConnectionLost = false;
        $this->firstIdOnConnection = $this->currentId() + 1;
    }

    /**
     * Closes the connection and refuses any later request, for a caller that must not reach the server again.
     */
    public function closeForGood(): void
    {
        $this->close();
        $this->isClosedForGood = true;
    }

    /**
     * Closes a connection that failed, keeping one upgraded with StartTLS closed so it is never reopened in the clear.
     */
    public function closeAfterFailure(): void
    {
        $isUpgradedConnectionLost = $this->isUpgraded || $this->isUpgradedConnectionLost;
        $this->close();
        $this->isUpgradedConnectionLost = $isUpgradedConnectionLost;
    }

    /**
     * Decodes search result entries directly from BER, and anything else through the ASN.1 type graph.
     *
     * @throws PartialMessageException
     * @throws ProtocolException
     */
    protected function decode(string $bytes): Message
    {
        try {
            $entry = $this->entryDecoder->decode(
                $bytes,
                SearchResultEntry::TAG_NUMBER,
            );
        } catch (PartialPduException $e) {
            throw new PartialMessageException(
                $e->getMessage(),
                $e->getCode(),
                $e,
            );
        } catch (EncoderException) {
            # A malformed entry is decoded through the type graph, so it fails or is tolerated as any other message is.
            return parent::decode($bytes);
        }

        if ($entry === null || $this->isEntryMessageIdInvalid($entry)) {
            return parent::decode($bytes);
        }

        $message = new Message(
            new LdapMessageResponse(
                $entry->messageId,
                SearchResultEntry::fromAttributeEntry($entry),
            ),
            $entry->length,
        );
        $this->onMessageDecoded($message);

        return $message;
    }

    /**
     * {@inheritDoc}
     * @throws ProtocolException
     * @throws MessageDecodeException
     */
    protected function constructMessage(
        Message $message,
        ?int $id = null,
    ): LdapMessageResponse {
        $type = $message->getMessage();

        if ($type instanceof LdapMessageResponse) {
            return $type;
        }
        if (!$type instanceof AbstractType) {
            throw new ProtocolException('The message received is invalid.');
        }

        return $this->messageDecoder->decode($type);
    }

    /**
     * @throws ConnectionException when a connection upgraded with StartTLS was lost and the caller has not closed it.
     */
    private function initSocket(): void
    {
        if ($this->isClosedForGood) {
            throw new ConnectionException('The connection was closed for good and is not reopened.');
        }
        if ($this->isUpgradedConnectionLost) {
            throw new ConnectionException('The connection secured with StartTLS was lost. Disconnect before connecting again.');
        }
        if ($this->shouldReconnect) {
            $this->socket = $this->socketPool->connect();
            $this->shouldReconnect = false;
        }
    }

    /**
     * RFC 4511 §4.4.1: a server that ends the session may say why first, which the failed send would otherwise hide.
     *
     * @throws UnsolicitedNotificationException
     */
    private function throwPendingDisconnectNotice(): void
    {
        try {
            while ($this->hasPendingData()) {
                $this->getMessage();
            }
        } catch (UnsolicitedNotificationException $e) {
            if ($e->isNoticeOfDisconnection()) {
                throw $e;
            }
        } catch (ConnectionException|ProtocolException) {
            // Without a notice to read, the failure of the send is the one to report.
        }
    }

    /**
     * Passes over a late answer, and closes the connection on any other than the one asked for.
     *
     * @throws ProtocolException
     */
    private function closeUnlessLate(
        LdapMessage $message,
        int $id,
    ): void {
        $messageId = $message->getMessageId();
        if ($messageId > 0 && $messageId < $this->firstAwaitedId) {
            return;
        }
        $this->closeAfterFailure();

        throw new ProtocolException(sprintf(
            'Expected message ID %s, but received %s',
            $id,
            $messageId,
        ));
    }

    private function isEntryMessageIdInvalid(AttributeEntryMessage $entry): bool
    {
        return $entry->messageId < 0
            || $entry->messageId > LdapMessage::MAX_INT;
    }
}
