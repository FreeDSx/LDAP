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

namespace FreeDSx\Ldap\Protocol;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Encoder\EncoderInterface;
use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Asn1\Exception\PduElementsException;
use FreeDSx\Asn1\Exception\PduLengthException;
use FreeDSx\Asn1\Helper\AttributeEntryEncoder;
use FreeDSx\Asn1\Type\SequenceOfType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Exception\RequestSizeExceededException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\PartialMessageException;
use FreeDSx\Socket\Queue\Asn1MessageQueue;
use FreeDSx\Socket\Queue\Message;
use FreeDSx\Socket\SocketInterface;
use FreeDSx\Socket\Tls\Certificate;
use Generator;

use function strlen;
use function substr;

/**
 * The LDAP Queue class for sending and receiving messages.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LdapQueue extends Asn1MessageQueue
{
    private const BUFFER_SIZE = 8192;

    private int $id = 0;

    private readonly AttributeEntryEncoder $entryEncoder;

    public function __construct(
        SocketInterface $socket,
        ?EncoderInterface $encoder = null,
    ) {
        parent::__construct(
            $socket,
            $encoder ?? new LdapEncoder(),
        );
        $this->entryEncoder = new AttributeEntryEncoder();
    }

    /**
     * Encrypt messages sent by the socket for the queue.
     *
     * @throws ConnectionException
     */
    public function encrypt(): static
    {
        // Anything read ahead arrived in the clear and should be dropped.
        $this->buffer = '';
        $this->toConsume = '';

        $this->socket->encrypt(true);

        return $this;
    }

    public function hasBufferedInput(): bool
    {
        return $this->hasBuffer();
    }

    public function isEncrypted(): bool
    {
        return ($this->socket->isConnected() && $this->socket->isEncrypted());
    }

    public function peerCertificate(): ?Certificate
    {
        return $this->socket->getPeerCertificate();
    }

    /**
     * Cleanly close the socket and clear buffer contents.
     */
    public function close(): void
    {
        $this->socket->close();
        $this->buffer = '';
        $this->toConsume = '';
    }

    /**
     * Generates a message ID to be sent out the queue.
     */
    public function generateId(): int
    {
        return ++$this->id;
    }

    /**
     * Get the current ID that the queue is on.
     */
    public function currentId(): int
    {
        return $this->id;
    }

    public function isConnected(): bool
    {
        return $this->socket->isConnected();
    }

    /**
     * {@inheritDoc}
     *
     * @throws RequestSizeExceededException
     * @throws ProtocolException
     * @throws PartialMessageException
     */
    protected function decode(string $bytes): Message
    {
        try {
            $message = parent::decode($bytes);
        } catch (PduLengthException|PduElementsException $e) {
            throw new RequestSizeExceededException(
                $e->getMessage(),
                previous: $e,
            );
        } catch (EncoderException $e) {
            throw new ProtocolException(
                $e->getMessage(),
                previous: $e,
            );
        }
        $this->onMessageDecoded($message);

        return $message;
    }

    /**
     * Send LDAP messages out the socket.
     *
     * Accepts any iterable (array, generator, …) so streaming producers can feed messages without
     * materializing them up front. Messages are encoded and appended to an 8KB buffer; the buffer
     * flushes whenever it fills, keeping syscall count low on large result sets.
     *
     * @param iterable<LdapMessage> $messages
     * @throws EncoderException
     * @throws ConnectionException
     */
    protected function sendLdapMessage(iterable $messages): static
    {
        return $this->sendEncoded($this->encodeLazily($messages));
    }

    /**
     * Send messages that are already encoded, in writes of at most 8KB.
     *
     * @param iterable<string> $messages
     * @throws ConnectionException
     */
    protected function sendEncoded(iterable $messages): static
    {
        $buffer = '';

        foreach ($messages as $encoded) {
            $this->onMessageEncoded($encoded);
            $buffer .= $encoded;
            $buffer = $this->flushFilledChunks($buffer);
        }

        if (strlen($buffer) > 0) {
            $this->writeToSocket($buffer);
        }

        return $this;
    }

    /**
     * Encodes a message to BER, taking a dedicated fast path for search result entries.
     *
     * @throws ProtocolException
     */
    protected function encodeMessage(LdapMessage $message): string
    {
        try {
            return $this->encodeMessageBody($message);
        } catch (EncoderException $e) {
            throw new ProtocolException(
                'The response could not be encoded.',
                previous: $e,
            );
        }
    }

    /**
     * Extension point every outgoing byte passes through on its way to the socket.
     *
     * @throws ConnectionException
     */
    protected function writeToSocket(string $bytes): void
    {
        $this->socket->write($bytes);
    }

    /**
     * Extension point invoked with each message's encoded bytes as it is sent.
     */
    protected function onMessageEncoded(string $encoded): void {}

    /**
     * Extension point invoked with each message decoded off the socket.
     */
    protected function onMessageDecoded(Message $message): void {}

    /**
     * True if data is already buffered or available on the socket without blocking.
     */
    protected function hasPendingData(): bool
    {
        if ($this->hasBuffer()) {
            return true;
        }

        $data = $this->socket->readAvailable();
        if ($data === '') {
            return false;
        }

        $this->buffer .= $data;

        return true;
    }

    /**
     * @throws ConnectionException
     * @throws ProtocolException
     * @throws UnsolicitedNotificationException
     */
    protected function getAndValidateMessage(?int $id): LdapMessage
    {
        $message = parent::getMessage($id);

        if (!$message instanceof LdapMessage) {
            throw new ProtocolException(sprintf(
                'Expected instance of LdapMessage, received %s',
                is_object($message) ? $message::class : gettype($message),
            ));
        }

        /**
         * This logic exists in the queue because an unsolicited notification can be received at any time. So we cannot
         * rely on logic in the handler determined for the initial request / response.
         */
        if ($message->getMessageId() === 0 && $message instanceof LdapMessageResponse && $message->getResponse() instanceof ExtendedResponse) {
            /** @var ExtendedResponse $response */
            $response = $message->getResponse();
            throw new UnsolicitedNotificationException(
                $response->getDiagnosticMessage(),
                $response->getResultCode(),
                null,
                (string) $response->getName(),
            );
        }
        if ($id !== null && $message->getMessageId() !== $id) {
            throw new ProtocolException(sprintf(
                'Expected message ID %s, but received %s',
                $id,
                $message->getMessageId(),
            ));
        }

        return  $message;
    }

    /**
     * @param iterable<LdapMessage> $messages
     * @return Generator<string>
     * @throws ProtocolException
     */
    private function encodeLazily(iterable $messages): Generator
    {
        foreach ($messages as $message) {
            yield $this->encodeMessage($message);
        }
    }

    private function flushFilledChunks(string $buffer): string
    {
        $length = strlen($buffer);
        $offset = 0;

        while ($length - $offset >= self::BUFFER_SIZE) {
            $this->writeToSocket(substr(
                $buffer,
                $offset,
                self::BUFFER_SIZE,
            ));
            $offset += self::BUFFER_SIZE;
        }

        return substr(
            $buffer,
            $offset,
        );
    }

    /**
     * @throws EncoderException
     */
    private function encodeMessageBody(LdapMessage $message): string
    {
        $response = $message instanceof LdapMessageResponse
            ? $message->getResponse()
            : null;

        if (!($response instanceof SearchResultEntry)) {
            return $this->encoder->encode($message->toAsn1());
        }

        $entry = $response->getEntry();
        $controls = $message->controls()->toArray();
        if ($controls === []) {
            return $this->entryEncoder->encodeMessage(
                $message->getMessageId(),
                SearchResultEntry::TAG_NUMBER,
                $entry->getDn()->toString(),
                $this->attributeList($entry),
            );
        }

        return $this->encodeEntryWithControls(
            $message->getMessageId(),
            $entry,
            $controls,
        );
    }

    /**
     * @param Control[] $controls
     * @throws EncoderException
     */
    private function encodeEntryWithControls(
        int $messageId,
        Entry $entry,
        array $controls,
    ): string {
        /** @var SequenceOfType $context */
        $context = Asn1::context(
            tagNumber: 0,
            type: Asn1::sequenceOf(),
        );
        foreach ($controls as $control) {
            $context->addChild($control->toAsn1());
        }

        return $this->encoder->encode(Asn1::sequence(
            Asn1::integer($messageId),
            Asn1::raw($this->entryEncoder->encodeEntry(
                SearchResultEntry::TAG_NUMBER,
                $entry->getDn()->toString(),
                $this->attributeList($entry),
            )),
            $context,
        ));
    }

    /**
     * Each attribute of the entry as its description and values.
     *
     * @return list<array{0: string, 1: string[]}>
     */
    private function attributeList(Entry $entry): array
    {
        $attributes = [];
        foreach ($entry->getAttributes() as $attribute) {
            $attributes[] = [
                $attribute->getDescription(),
                $attribute->getValues(),
            ];
        }

        return $attributes;
    }
}
