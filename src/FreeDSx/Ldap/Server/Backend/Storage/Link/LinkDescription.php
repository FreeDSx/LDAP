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

namespace FreeDSx\Ldap\Server\Backend\Storage\Link;

use FreeDSx\Ldap\Entry\Attribute;

use function rtrim;
use function str_contains;
use function strpos;
use function strtolower;
use function substr;

/**
 * The attribute description a linked value is kept under: the lowercased type, then its options lowercased and sorted.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LinkDescription
{
    public static function of(Attribute $attribute): string
    {
        $type = Attribute::normalizeName($attribute->getName());

        return $attribute->hasOptions()
            ? $type . ';' . $attribute->getOptions()->toString(true)
            : $type;
    }

    /**
     * The description in the form links are keyed by, however it was spelled.
     */
    public static function normalized(string $description): string
    {
        $hasOptions = str_contains(
            $description,
            ';',
        );

        return $hasOptions
            ? self::of(new Attribute($description))
            : strtolower($description);
    }

    /**
     * The stored type and options, the options wrapped in separators so one can be matched alone.
     *
     * @return array{string, string}
     */
    public static function stored(string $description): array
    {
        $separator = strpos(
            $description,
            ';',
        );

        if ($separator === false) {
            return [$description, ''];
        }

        return [
            substr(
                $description,
                0,
                $separator,
            ),
            substr(
                $description,
                $separator,
            ) . ';',
        ];
    }

    /**
     * The patterns a stored options column matches when it holds every option of the description.
     *
     * @return list<string>
     */
    public static function optionPatterns(string $description): array
    {
        $patterns = [];

        foreach ((new Attribute($description))->getOptions() as $option) {
            $patterns[] = '%;' . $option->toString(true) . ';%';
        }

        return $patterns;
    }

    /**
     * The description a stored type and its stored options stand for.
     */
    public static function fromStored(
        string $type,
        string $options,
    ): string {
        return $options === ''
            ? $type
            : $type . rtrim(
                $options,
                ';',
            );
    }
}
