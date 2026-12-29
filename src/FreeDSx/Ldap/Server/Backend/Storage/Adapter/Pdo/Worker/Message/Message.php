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

namespace FreeDSx\Ldap\Server\Backend\Storage\Adapter\Pdo\Worker\Message;

use SensitiveParameter;

use function pack;
use function serialize;
use function strlen;
use function unserialize;

/**
 * One message between the server and a query worker, unpacked only once its content is needed.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class Message
{
    /**
     * The bytes ahead of the content (its length and the type).
     */
    public const HEADER_LENGTH = 5;

    public function __construct(
        public int $type,
        private string $packed,
    ) {}

    /**
     * @param array<array-key, mixed> $content
     */
    public static function of(
        Operation|Reply $type,
        #[SensitiveParameter]
        array $content = [],
    ): self {
        return new self(
            $type->value,
            serialize($content),
        );
    }

    /**
     * @return array<array-key, mixed>
     */
    public function content(): array
    {
        return (array) unserialize(
            $this->packed,
            ['allowed_classes' => false],
        );
    }

    public function toBytes(): string
    {
        return pack(
            'NC',
            strlen($this->packed),
            $this->type,
        ) . $this->packed;
    }
}
