using Virsimo.Iroh.Base;
using Virsimo.Iroh.Blobs.Protocol;
using Xunit;

namespace Virsimo.Iroh.Blobs.Tests;

/// <summary>
/// The response encoding, checked against bao-tree 0.16.0 — the crate iroh-blobs 0.103.0 depends on
/// — rather than against itself.
/// </summary>
public class BaoEncodingTests
{
    /// <summary>
    /// The same test data bao-tree uses in its own tests: byte <c>i</c> is <c>i / 1024</c>, so every
    /// chunk hashes differently and a hex dump shows where the chunk boundaries are.
    /// </summary>
    private static byte[] TestData(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < length; i++)
        {
            data[i] = (byte)(i / Blake3.ChunkSize);
        }

        return data;
    }

    private static ChunkRanges Ranges(string name) => name switch
    {
        "all" => ChunkRanges.All,
        "chunk0" => ChunkRanges.Chunks(0, 1),
        "chunks4to8" => ChunkRanges.Chunks(4, 8),
        "chunks16to32" => ChunkRanges.Chunks(16, 32),
        "chunks30to34" => ChunkRanges.Chunks(30, 34),
        "lastchunk" => ChunkRanges.LastChunk,
        "from16" => ChunkRanges.From(16),
        "empty" => ChunkRanges.Empty,
        _ => throw new ArgumentOutOfRangeException(nameof(name), name, "No such range in the vector table."),
    };

    /// <summary>
    /// Every row is <c>size range root length digest</c>, produced by running bao-tree 0.16.0's own
    /// encoder over <see cref="TestData"/> at <c>BlockSize::from_chunk_log(4)</c>:
    /// <code>
    /// let outboard = PreOrderMemOutboard::create(data, BlockSize::from_chunk_log(4));
    /// let mut encoded = (data.len() as u64).to_le_bytes().to_vec();
    /// encode_ranges_validated(data, &amp;outboard, &amp;ranges, &amp;mut encoded).unwrap();
    /// </code>
    /// <c>root</c> is the outboard's root hash, <c>length</c> the size of the encoding in bytes and
    /// <c>digest</c> its BLAKE3 hash. A digest rather than the bytes because a whole-blob encoding
    /// is the blob plus change, and pinning the digest pins the bytes just as tightly.
    /// </summary>
    private const string Vectors = """
        0 all af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 chunk0 af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 chunks4to8 af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 chunks16to32 af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 chunks30to34 af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 lastchunk af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 from16 af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        0 empty af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262 8 71e0a99173564931c0b8acc52d2685a8e39c64dc52e3d02390fdac2a12b155cb
        1 all 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 chunk0 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 chunks4to8 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 chunks16to32 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 chunks30to34 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 lastchunk 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 from16 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 9 9b779f74b305adc3ec513485085d52e95f9ce4fbaf9e56cb02d38a07e19353df
        1 empty 2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213 8 1a0d12016999e47689dae5744d2b8c1903faf7ca2886a658150083100ef2c8ee
        1024 all d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 chunk0 d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 chunks4to8 d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 chunks16to32 d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 chunks30to34 d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 lastchunk d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 from16 d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 1032 8c75425a30ff706c02664b66a7f7904152d6217ce4d5993b13fcead82673f8e8
        1024 empty d6fd9de5bccf223f523b316c9cd1cf9a9d87ea42473d68e011dad13f09bf8917 8 d27e778a2b838caf6be23c7528e6f1f7beb6bff048f9cf9a8fdb2767c74215b3
        1025 all 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 1033 6f355588aac7d42bd9a564bd51ac528ab41ba65fa23654f784d1db124fac6dc3
        1025 chunk0 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 1096 647b398da0a865bc71c1cee00ba09f7d5933228ad4ac07def2eefa251e60cf6b
        1025 chunks4to8 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 73 e9aee01899962f46dd17c7b473bc9785ad2d74bf7c2ebdc063ca5ce20465e7b6
        1025 chunks16to32 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 73 e9aee01899962f46dd17c7b473bc9785ad2d74bf7c2ebdc063ca5ce20465e7b6
        1025 chunks30to34 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 73 e9aee01899962f46dd17c7b473bc9785ad2d74bf7c2ebdc063ca5ce20465e7b6
        1025 lastchunk 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 73 e9aee01899962f46dd17c7b473bc9785ad2d74bf7c2ebdc063ca5ce20465e7b6
        1025 from16 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 73 e9aee01899962f46dd17c7b473bc9785ad2d74bf7c2ebdc063ca5ce20465e7b6
        1025 empty 39f6832c1137b08fe0c1db6b17001c7a47215b6d5d93908af266baa0a95a4c61 8 e519f31e1e0f74c0774dfe0d21f1e0ed29ac6530fb6a9cf50d4a04f679fabbb5
        4096 all 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 4104 04553027a89787214c252bacc3f29d8b5a0ba629106f3617212849680145a688
        4096 chunk0 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 2f2441776d3ead86e223772858df0bf0a64570467eb8d110d3181486dd778911
        4096 chunks4to8 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 bf3b6b56e6455843e316feeccf836c6fd53c5a16e1bf4c7f3f24922c38ced96d
        4096 chunks16to32 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 bf3b6b56e6455843e316feeccf836c6fd53c5a16e1bf4c7f3f24922c38ced96d
        4096 chunks30to34 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 bf3b6b56e6455843e316feeccf836c6fd53c5a16e1bf4c7f3f24922c38ced96d
        4096 lastchunk 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 bf3b6b56e6455843e316feeccf836c6fd53c5a16e1bf4c7f3f24922c38ced96d
        4096 from16 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 1160 bf3b6b56e6455843e316feeccf836c6fd53c5a16e1bf4c7f3f24922c38ced96d
        4096 empty 3fc2dd52241c55c5a97b471746a520659bb7480a264a5c44c7e9fa9fcdc1e97d 8 6f0ebfb1f109a1f7dbd1b741880d21a5298af44b57cad02d620f77858fb76dca
        16383 all 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 16391 4450cda6c3f451c5c3356b01f879ff3101a81ab99f20138589a53cdf7ea18eee
        16383 chunk0 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 1288 979a927f4894a62d76adffd6c02a2025a76adeb39c0b9724c3d5ab17e3bb96cc
        16383 chunks4to8 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 4232 0bca178d4f87e558303be8e12fe275a6856b7f59b32e212d799f7f567e5e605d
        16383 chunks16to32 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 1287 418768f2658cbd71fb2ae38c73333af3de3cd48c2376691d0e5dd2157c80f00c
        16383 chunks30to34 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 1287 418768f2658cbd71fb2ae38c73333af3de3cd48c2376691d0e5dd2157c80f00c
        16383 lastchunk 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 1287 418768f2658cbd71fb2ae38c73333af3de3cd48c2376691d0e5dd2157c80f00c
        16383 from16 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 1287 418768f2658cbd71fb2ae38c73333af3de3cd48c2376691d0e5dd2157c80f00c
        16383 empty 3e72a966b4c06c89edf0e0c2619b856b9e9a525b58f8872e6f8d50a6fc88063d 8 1c74f8e06ab5c526b3aa6e190ec2b8483a4474971a1cf9c8379b7ce6edcd20e1
        16384 all 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 16392 8f6f87d853641f1409a4750458f2c4f65ef56a59bd7077a6f8cdf4a081eac28d
        16384 chunk0 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 1288 ed67139d6cda308f70382c1e1c1a39ac7a91b1d4e7b94559ec98ea7bfb610aea
        16384 chunks4to8 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 4232 c4e5d54a0b9743079795424903261239be4fc397371188fee841442511343ea8
        16384 chunks16to32 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 1288 e940bd4af55e3c577b3e255ca47245463d0e2443cd75ab7b9a7e5cc9788602d6
        16384 chunks30to34 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 1288 e940bd4af55e3c577b3e255ca47245463d0e2443cd75ab7b9a7e5cc9788602d6
        16384 lastchunk 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 1288 e940bd4af55e3c577b3e255ca47245463d0e2443cd75ab7b9a7e5cc9788602d6
        16384 from16 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 1288 e940bd4af55e3c577b3e255ca47245463d0e2443cd75ab7b9a7e5cc9788602d6
        16384 empty 652cf60527aadffe64d47bfd4983be8819cd16d06ebbc994e1b19ad510266bfd 8 4ad966242470e4936fb47468105acdb0fb5d89ec383379f806e1d8c454406a3a
        16385 all 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 16457 cb0bb70e044de3149c69bf50bf4f2c499978e8193d7b564863207d2b81cc1476
        16385 chunk0 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 1352 277bf781068b37e86899877fc0304e039af5fcc6505d35b6dd16b517111f160d
        16385 chunks4to8 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 4296 c7c310e8b4d80e1034eb49b26ded49141c9f274d18dcfab5d7af249ad1baa936
        16385 chunks16to32 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 73 63aef1da45f6d1a78faaa739795f6d87b1ffd141025eb241a9f42e866ea11adf
        16385 chunks30to34 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 73 63aef1da45f6d1a78faaa739795f6d87b1ffd141025eb241a9f42e866ea11adf
        16385 lastchunk 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 73 63aef1da45f6d1a78faaa739795f6d87b1ffd141025eb241a9f42e866ea11adf
        16385 from16 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 73 63aef1da45f6d1a78faaa739795f6d87b1ffd141025eb241a9f42e866ea11adf
        16385 empty 948bfc97a751aea68d1b27fd96e8b9d7964cc568799db32d1e1ccaacf96d819d 8 3d909cba37d6cdfe6c349ce3122595a8ff9e4a471f40db53aa87818ee37b2655
        32768 all a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 32840 ae64f33034d0ae282eef8b479cea0d003fb35f5e8b9a3ac87acd55fa892d383a
        32768 chunk0 a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 1352 19a1c2e9f440195f0a0fced1b73ece54f2b58bbcf4f22ddb95ad5cf3a9e41fa4
        32768 chunks4to8 a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 4296 1c377acf5136f870745ccccae0485c67a100c5225d5f5885c56e7d691d01b79b
        32768 chunks16to32 a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 16456 028e8e11b7ce04b2f751c7fd63e8d63f0230fb82c8978b411f0dc74ad38eca3e
        32768 chunks30to34 a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 2312 b96592ba55e6ad9b80c2faf4f3c7c104c1346f3f78d15803e99085947951f566
        32768 lastchunk a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 1352 dd460006cdbe7d4ec0cb4fd045fc281eaa14f3e7247f80fc5a1ae7fd517f7355
        32768 from16 a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 16456 028e8e11b7ce04b2f751c7fd63e8d63f0230fb82c8978b411f0dc74ad38eca3e
        32768 empty a0ada6b20acd7270322fd23343156143ee195ba58913ed5e91eae2bbf3578ee7 8 2e6234da7547f15aebe464fe645c354a93920c5a9e6a6e097354758998ca410a
        32769 all cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 32905 37cc5764d04092759d2540a183bf11ba0cafff5bef76399974a293b4add1eee3
        32769 chunk0 cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 1416 eeb711e053915346fbdd79699a29b5319084a55426a47ad3f1c55c886ace0200
        32769 chunks4to8 cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 4360 83838668a29f2e74da110b7a542d0cbc337c1d5deb8d202ab04c6925aa2abb99
        32769 chunks16to32 cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 16520 c27eb3b3cc2e2504e68b3e119a7828c797fbb96fd779a72d1833f713fcf12df9
        32769 chunks30to34 cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 2377 a0cd41d2c2f71ba55196b9de2d32db664777dae5d708f9550b7d16e6a5da8125
        32769 lastchunk cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 73 c6c68e8dd28ca4a74c413060715fa56bdcb2571729549dc4a81743c3ddd8c114
        32769 from16 cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 16521 a4e9f98535a756ab682c47b8656ae931166b30006fe1b9650b98d5a02e12dd02
        32769 empty cc37332b3cc24e5dc4862113bde6270e29f18279cd91bbbd3956042f2b63111d 8 9b1fcc8cf61a903c7229f6449068efd89cf1cf2fc7402576b70ab0f99060a841
        65536 all 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 65736 401695a977ea7e73b80cc2031ed69a700e5bad125da64fe393457f16477cf6d6
        65536 chunk0 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 1416 c992d230e9fff146aeb341e75ff036e480308d1ef88b0a45a80fc38096e08692
        65536 chunks4to8 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 4360 a124b264bdcf37c5651f420674ae177b4aeff8296f95a862a279d170ffcca5bf
        65536 chunks16to32 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 16520 01712a9d073b110df3809ea3e84811cc2205f69dd20f54e3464d75065bdd509f
        65536 chunks30to34 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 4680 15f2608a4d76e3d46b9a8d0a1067fc094309b11ccea1c1d34c2e83227c5b9fed
        65536 lastchunk 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 1416 1de360161260775778d54b17e0d50672310455d5e8c4845d5cf5e262918c30cc
        65536 from16 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 49352 b1c40df3dc8fb09a28a50b09f45efef6be0cad438fd958627e409d5963625c26
        65536 empty 51b297466a5518490da9c26d86171c5a4bf632968f0f0d9c898837e34fa4702f 8 15e51894f8fe4cfccf5db6f328cdcaa6cd6fcc274d5fa97e6a56a696b491fae2
        100000 all 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 100392 da1f20b43fd8af859d328e4b89dad27bbc068875eccc934b3ee8e75d0bf3754b
        100000 chunk0 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 1480 d4fdb25483699af1362a87c5602882cca31dcdda9d7a3886bdfa7524bb41e8e2
        100000 chunks4to8 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 4424 0c7710c16f0fa3b1699c43b0820d6e842a500742e579d420456425897922dcd8
        100000 chunks16to32 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 16584 90b3a7827ba3e46b7349a94ba96c2657b7aae31ea3e463273ff4d81c2266091c
        100000 chunks30to34 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 4744 ff9acae315d4fb0568a82b0c95aa29a771a99f5dcfa65d34d1d9341e51ca2934
        100000 lastchunk 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 872 843f96f46b8e1f0a1f18e2cec48ba6350a662fa659d578927d3a86c3fdf977e6
        100000 from16 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 84008 9f7972824182cf2a1f081aae737fd30883fe9f05b9f20d9f27decfe04fa815b3
        100000 empty 470fe22a67d11dd5db95819c58aee60a5c02d331730adddadd668a1ecb00f6eb 8 0252bba9cf824574d8b89305c269a7237f2f6abcbc7c7fd1a42c01e032969832
        """;

    public static TheoryData<int, string, string, int, string> Table()
    {
        var rows = new TheoryData<int, string, string, int, string>();

        foreach (var line in Vectors.Split('\n'))
        {
            var fields = line.Trim().Split(' ');
            rows.Add(int.Parse(fields[0]), fields[1], fields[2], int.Parse(fields[3]), fields[4]);
        }

        return rows;
    }

    [Theory]
    [MemberData(nameof(Table))]
    public void MatchesBaoTree(int size, string range, string root, int length, string digest)
    {
        var data = TestData(size);

        Assert.Equal(root, Hash.Of(data).ToString());

        var encoded = VerifiedStream.Encode(data, Ranges(range));

        Assert.Equal(length, encoded.Length);
        Assert.Equal(digest, Convert.ToHexStringLower(Blake3.Hash(encoded)));
    }

    [Theory]
    [MemberData(nameof(Table))]
    public async Task DecodesWhatItEncodes(int size, string range, string root, int length, string digest)
    {
        _ = (length, digest);

        var data = TestData(size);
        var ranges = Ranges(range);

        using var encoded = new MemoryStream(VerifiedStream.Encode(data, ranges));
        var decoded = await VerifiedStream.DecodeAsync(
            encoded,
            Hash.Parse(root),
            ranges,
            TestContext.Current.CancellationToken);

        // Every hash on the way down has already been checked by the time this returns; what is left
        // to say is that the stream was consumed exactly, with no node left over.
        Assert.Equal(size, decoded.Length);
        Assert.Equal(encoded.Length, encoded.Position);

        if (ranges.IsAll)
        {
            Assert.Equal(data, decoded);
        }
    }

    [Theory]
    // Small enough to write out in full, and between them they cover the three shapes that carry
    // structure: an empty blob, a length header with nothing behind it, and a parent node followed
    // by a single chunk. Same bao-tree run as the table above.
    [InlineData(0, "all", "0000000000000000")]
    [InlineData(1, "all", "010000000000000000")]
    [InlineData(1, "empty", "0100000000000000")]
    [InlineData(
        1025,
        "lastchunk",
        "010400000000000091715ad631c858232d522cc2ff678052288c8c540fc6ab6c5fa5104cb63e0d39" +
        "643001556307bf5cfc148606fe13db12de819738b541235c75800ecfc991e96a01")]
    [InlineData(
        16385,
        "chunks16to32",
        "0140000000000000b165ad3c06f85bf90d7a9faca62825da807bb09b0fe684d5c6fedd1c8da18870" +
        "310dfd2223da2f49174a8256a444397735474d483450a140d73d031eb91784ef10")]
    [InlineData(
        32769,
        "lastchunk",
        "018000000000000075a1f613ed989c124d6ca60b518d917ca646fe0b14d8d64a09cc8ef8d930de35" +
        "6ed99acf1a7cbf120da9ba949a9a0a08428dc890c2993e71c6237af44d9f209420")]
    public void MatchesBaoTreeByteForByte(int size, string range, string expected)
    {
        var encoded = VerifiedStream.Encode(TestData(size), Ranges(range));

        Assert.Equal(expected, Convert.ToHexStringLower(encoded));
    }

    [Fact]
    public void AChunkGroupIsSixteenKibibytes()
    {
        // iroh's IROH_BLOCK_SIZE. It is load-bearing rather than a tuning knob: it decides which
        // nodes exist at all, so a peer that grouped differently would send a different byte stream.
        Assert.Equal(4, VerifiedStream.BlockLog);
        Assert.Equal(16, VerifiedStream.BlockChunks);
        Assert.Equal(16 * 1024, VerifiedStream.BlockBytes);

        // A blob of exactly one chunk group has no internal nodes: the whole thing is one leaf.
        Assert.Equal(8 + VerifiedStream.BlockBytes, VerifiedStream.Encode(TestData(VerifiedStream.BlockBytes)).Length);

        // One byte more and a node appears, because the tree now has two leaves.
        Assert.Equal(
            8 + 64 + VerifiedStream.BlockBytes + 1,
            VerifiedStream.Encode(TestData(VerifiedStream.BlockBytes + 1)).Length);
    }
}
